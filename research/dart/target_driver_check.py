"""New 21G93 native DART context producer -> lookup cases only."""
import argparse
import json
from pathlib import Path
import struct

from target_driver import view, read, save
from community import OriginalSource

B=0xfffffe0000000000
ALLOC=B+0x816d858
PRODUCER=B+0x816dcf0
PRODUCED=B+0x816dd90
LEVELS=B+0x816e900
LOOKUP=B+0x816ea9c
TTBR=B+0x9655d30
TCR=B+0x96567b8
TTBR_DECODE=B+0x964cbe8
PAGE_SHIFT_WRITE=B+0x964bdc4
TTBR_CONSUME=B+0x9656208
STACK=0x50000000
CONTEXT=0x51000000
TABLE_VA=0x60000000
DRIVER=0x52000000
MAPS=0x53000000
MMIO_VA=0x70000000


class TargetMethods:
    """Isolated explicit method ABI, strict bytes, original instructions.

    PAC entry/return are ABI boundaries without native key authentication.
    No native driver Bus or MMIO device is imported by this component.
    """
    def __init__(self,kernel):
        from capstone import Cs,CS_ARCH_ARM64
        from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID
        from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X29,UC_ARM64_REG_X30,UC_ARM64_REG_SP,UC_ARM64_REG_PC,UC_ARM64_REG_NZCV
        self.regs=[UC_ARM64_REG_X0+n for n in range(29)]+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
        self.SP,self.PC,self.NZCV=UC_ARM64_REG_SP,UC_ARM64_REG_PC,UC_ARM64_REG_NZCV
        self.uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        self.mapped=set();self.memory={};self.origins={};self.code={};self.events=[];self.trace=[]
        self.pending=None;self.stop_pcs=set();self.status=None
        self.sources=[]
        decoder=Cs(CS_ARCH_ARM64,0)
        for member,windows in (
            ('com.apple.kernel',((ALLOC,B+0x816d998),(PRODUCER,B+0x816dd30),
                (B+0x816dd70,PRODUCED),(LEVELS,B+0x816e970),(LOOKUP,B+0x816ec7c))),
            ('com.apple.driver.AppleT8110DART',((TTBR,B+0x9655d98),(TCR,B+0x9656820),
                (TTBR_DECODE,B+0x964cbf0),(PAGE_SHIFT_WRITE,B+0x964bdcc),
                (TTBR_CONSUME,B+0x9656214)))):
            raw,parsed,identity,_=view(kernel,member)
            for a,z in windows:
                data=read(raw,parsed,a,z-a)
                words=list(decoder.disasm(data,a))
                assert len(words)*4==z-a
                self.supply(a,data,origin='original 21G93 '+member)
                for word in words:self.code[word.address]=[word.bytes.hex(),word.mnemonic,word.op_str]
                self.sources.append(dict(member=identity,uuid=parsed['uuid'],entry=hex(a),end=hex(z),
                    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in words]))
            if member=='com.apple.kernel':
                self.supply(B+0x7015728,read(raw,parsed,B+0x7015728,48),origin='original immutable kernel masks/shifts')
        self.uc.hook_add(UC_HOOK_CODE,self._instruction)
        self.uc.hook_add(UC_HOOK_MEM_READ,self._read)
        self.uc.hook_add(UC_HOOK_MEM_WRITE,self._write)
        self.uc.hook_add(UC_HOOK_MEM_INVALID,self._invalid)
        self.supply(STACK,b'\xcc'*0x10000,origin='explicit software method ABI stack')

    def supply(self,address,data,*,origin):
        data=bytes(data)
        assert origin and 0<=address<1<<64 and address+len(data)<=1<<64
        for page in range(address&~0xfff,(address+len(data)+0xfff)&~0xfff,0x1000):
            if page not in self.mapped:
                self.uc.mem_map(page,0x1000);self.mapped.add(page)
        self.uc.mem_write(address,data)
        for n,value in enumerate(data):
            self.memory[address+n]=value;self.origins[address+n]=origin

    def u32(self,address,value,origin='explicit software method ABI field'):
        self.supply(address,struct.pack('<I',value),origin=origin)

    def u64(self,address,value,origin='explicit software method ABI field'):
        self.supply(address,struct.pack('<Q',value),origin=origin)

    def value(self,address,size=8):
        return int.from_bytes(bytes(self.memory[address+n]for n in range(size)),'little')

    def _stop(self,kind,**fields):
        self.pending=dict(kind=kind,pc=hex(self.uc.reg_read(self.PC)),**fields)
        self.status='pending';self.uc.emu_stop()

    def _instruction(self,uc,pc,size,_):
        if pc in self.stop_pcs:
            self.status='component_boundary';uc.emu_stop();return
        if pc not in self.code:
            self._stop('native_code_dependency',target=hex(pc));return
        word,mnemonic,operands=self.code[pc]
        self.trace.append([hex(pc),word,mnemonic,operands])
        if mnemonic in ('pacibsp','paciasp'):
            self.events.append(dict(kind='software_method_ABI_PAC_entry',pc=hex(pc)))
            uc.reg_write(self.PC,pc+4)
        elif mnemonic in ('retab','retaa','ret'):
            self.status='returned';uc.emu_stop()
        elif mnemonic=='bl' and int(operands.lstrip('#'),16) not in self.code:
            self._stop('native_call_dependency',target=operands.lstrip('#'))

    def _read(self,uc,access,address,size,value,_):
        absent=next((address+n for n in range(size)if address+n not in self.memory),None)
        if absent is not None:
            self._stop('missing_bytes',address=hex(address),size=size,first_missing=hex(absent));return
        self.events.append(dict(kind='read',pc=hex(uc.reg_read(self.PC)),address=hex(address),size=size,
            value=hex(self.value(address,size))))

    def _write(self,uc,access,address,size,value,_):
        if any(address+n not in self.memory for n in range(size)):
            self._stop('missing_write_destination',address=hex(address),size=size);return
        if any((address+n)&~3 in self.code for n in range(size)):
            self._stop('unexpected_code_write',address=hex(address),size=size);return
        self.events.append(dict(kind='write',pc=hex(uc.reg_read(self.PC)),address=hex(address),size=size,value=hex(value)))
        data=(value&((1<<(8*size))-1)).to_bytes(size,'little')
        for n,byte in enumerate(data):self.memory[address+n]=byte

    def _invalid(self,uc,access,address,size,value,_):
        if self.pending is None:self._stop('missing_bytes',address=hex(address),size=size,first_missing=hex(address))
        return False

    def frame(self):
        return dict(pc=hex(self.uc.reg_read(self.PC)),sp=hex(self.uc.reg_read(self.SP)),
            nzcv=hex(self.uc.reg_read(self.NZCV)),x=[hex(self.uc.reg_read(r))for r in self.regs])

    def invoke(self,entry,args=(),*,registers=None,stop_pcs=()):
        for register in self.regs:self.uc.reg_write(register,0)
        self.uc.reg_write(self.SP,STACK+0xff00)
        self.uc.reg_write(self.NZCV,0)
        for n,value in enumerate(args):self.uc.reg_write(self.regs[n],value)
        for n,value in (registers or {}).items():self.uc.reg_write(self.regs[n],value)
        self.uc.reg_write(self.PC,entry)
        self.stop_pcs=set(stop_pcs)
        return self.resume()

    def resume(self):
        from unicorn import UcError
        initial=self.frame();trace_start=len(self.trace);event_start=len(self.events)
        self.pending=None;self.status='running'
        try:self.uc.emu_start(self.uc.reg_read(self.PC),0,count=10000)
        except UcError:
            if self.pending is None:raise
        assert self.status!='running','instruction limit without declared boundary'
        return dict(status=self.status,input_kind='software_method_ABI',native_hardware_mapping_produced=False,
            initial_frame=initial,final_frame=self.frame(),pending=self.pending,
            words=self.trace[trace_start:],events=self.events[event_start:])

    def snapshot(self):
        blocks=[]
        for address in sorted(self.memory):
            origin=self.origins[address]
            if blocks and address==blocks[-1]['address']+len(blocks[-1]['data']) and origin==blocks[-1]['origin']:
                blocks[-1]['data'].append(self.memory[address])
            else:blocks.append(dict(address=address,data=bytearray([self.memory[address]]),origin=origin))
        return dict(input_kind='software_method_ABI',frame=self.frame(),pending=self.pending,
            stop_pcs=[hex(p)for p in self.stop_pcs],
            memory=[dict(address=hex(b['address']),data=b['data'].hex(),origin=b['origin'])for b in blocks])

    @classmethod
    def restore(cls,kernel,state):
        obj=cls(kernel)
        for b in state['memory']:obj.supply(int(b['address'],16),bytes.fromhex(b['data']),origin=b['origin'])
        for register,value in zip(obj.regs,state['frame']['x']):obj.uc.reg_write(register,int(value,16))
        for key,register in (('sp',obj.SP),('pc',obj.PC),('nzcv',obj.NZCV)):
            obj.uc.reg_write(register,int(state['frame'][key],16))
        obj.stop_pcs={int(p,16)for p in state['stop_pcs']}
        return obj


def check(kernel,source_root,fixture,output):
    output.mkdir(parents=True,exist_ok=True)
    save(output/'execution-experiment.json',dict(
        hypothesis='actual target context allocation and root publication feed the unchanged full target lookup, while native fields agree with pinned community encodings',
        expected='original context association/root-PTE stores, bit3/16KiB/TTBR decoding, exact lookup PA, strict missing bytes/call boundaries with recoverable Frame',
        reject='prepopulate expected context/root-PTE association, replace unknown native objects, confuse PA with VA, or skip target dataflow'))
    original=OriginalSource(source_root)
    accepted=json.loads(fixture.read_text())
    cases=[];runs=[]
    def record(name,condition):
        assert condition,name
        cases.append(dict(name=name,status='PASS'))
    def run(machine,name,entry,args=(),**kwargs):
        result=machine.invoke(entry,args,**kwargs);result['name']=name;runs.append(result)
        return result
    machine=TargetMethods(kernel)
    save(output/'source-words.json',machine.sources)
    missing=run(machine,'native allocator absent context',ALLOC,(CONTEXT,0,1))
    record('native first context read stops instead of receiving a default object',missing['pending']['first_missing']==hex(CONTEXT+0xa28))
    checkpoint=json.loads(json.dumps(machine.snapshot()))
    save(output/'missing-context-frame.json',checkpoint)
    machine=TargetMethods.restore(kernel,checkpoint)
    # Explicit isolated software ABI: the native caller must actually produce
    # these metadata/arena bytes before it can use this component natively.
    machine.supply(CONTEXT,b'\0'*0x1000,origin='explicit software method ABI IOMMU context/arena')
    machine.u32(CONTEXT+0xa28,16)
    machine.u32(CONTEXT+0xa20,0x10000000)
    machine.u32(CONTEXT+0xa24,0x04000000)
    machine.u64(CONTEXT+0xa70,0xa78,origin='software ABI cursor equal to target initializer816da24 constant')
    allocated=machine.resume();allocated['name']='resume actual allocator';runs.append(allocated)
    child=int(allocated['final_frame']['x'][0],16)
    record('complete target allocator publishes SID0 context and bitmap',allocated['status']=='returned' and child==CONTEXT+0xa78
        and machine.value(CONTEXT+0x170)==child and machine.value(CONTEXT+0x978)&1
        and machine.value(CONTEXT+0xa70)==0xab8 and machine.value(child+0x14,4)==0x80000009)
    # The fixture supplies physical pages. Their CPU VA alias is a separate,
    # explicitly declared software window, never a native physical-as-VA cast.
    table_blocks=accepted['inputs']['physical_blocks']
    root=min(int(b['physical_address'],16)for b in table_blocks)
    top=max(int(b['physical_address'],16)+len(bytes.fromhex(b['data']))for b in table_blocks)
    for block in table_blocks:
        pa=int(block['physical_address'],16)
        machine.supply(TABLE_VA+pa-root,bytes.fromhex(block['data']),origin='software ABI VA alias of accepted physical table '+hex(pa))
    sp=STACK+0xff00;fp=sp+0x100
    machine.u64(sp+0x68,0x04000000)
    machine.u64(sp+0x48,0x1234)
    machine.u64(sp+0x70,0x5678)
    machine.u32(fp-0x64,0)
    publication=run(machine,'actual root writer component',PRODUCER,registers={0:child,19:0,20:top-root,21:0,
        22:TABLE_VA,23:root,26:0x10000000,27:top,28:CONTEXT,29:fp},stop_pcs=(PRODUCED,))
    record('target writer produces root PTE and distinct CPU VA/PA interval',publication['status']=='component_boundary'
        and machine.value(child)==int(original.hw.PTE(OFFSET=root>>14,VALID=1))
        and machine.value(child+0x18)==TABLE_VA and machine.value(child+0x20)==root
        and machine.value(child+0x28)==top and machine.value(child+0x14,4)==0x80000009)
    levels=run(machine,'complete target number-of-levels method',LEVELS,(CONTEXT,0))
    record('native context bit3 yields four software levels including root descriptor',levels['status']=='returned' and int(levels['final_frame']['x'][0],16)==4)
    iova=int(accepted['request']['iova'],16)
    for offset in (0,0x1000,0x5000):
        address=iova+offset
        result=run(machine,'complete native lookup '+hex(address),LOOKUP,(CONTEXT,0,address>>14,3))
        pointer=int(result['final_frame']['x'][0],16)
        assert result['status']=='returned' and pointer
        pte=original.hw.PTE(machine.value(pointer))
        translated=(pte.OFFSET<<14)+(address&0x3fff)
        expected=next(r for r in accepted['result']['physical_ranges']if int(r['iova'],16)<=address<int(r['iova'],16)+r['length'])
        assert translated==int(expected['physical_address'],16)+address-int(expected['iova'],16)
    record('original full lookup consumes actual produced context across both leaf tables',True)
    record('actual target lookup reads its original mask/shift constants',
        any(e['kind']=='read' and e['address']==hex(B+0x7015730)for r in runs for e in r['events']))
    # Exact native MMIO address selection through the driver's object fields.
    machine.supply(DRIVER,b'\0'*0x1800,origin='explicit software ABI AppleT8110DART object')
    machine.supply(MAPS,b'\0'*0x1000,origin='explicit software ABI instance mappings')
    machine.u64(DRIVER+0xc50,MAPS)
    machine.u32(DRIVER+0x99c,16)
    machine.u64(MAPS+0x70*2+0x20,MMIO_VA)
    raw_ttbr=int(original.hw.R_TTBR(ADDR=root>>14,VALID=1))
    machine.u32(MMIO_VA+0x1400+11*4,raw_ttbr,origin='software ABI explicit TTBR at mapped DART instance2 / SID11')
    ttbr=run(machine,'complete target TTBR read method',TTBR,(DRIVER,2,11))
    record('native TTBR address equals community offset1400 + SID*4',ttbr['status']=='returned'
        and int(ttbr['final_frame']['x'][0],16)==raw_ttbr
        and any(e['kind']=='read' and e['address']==hex(MMIO_VA+0x1400+44)for e in ttbr['events']))
    decode=run(machine,'native TTBR.ADDR extraction component',TTBR_DECODE,registers={16:raw_ttbr},stop_pcs=(B+0x964cbf0,))
    record('native fixed-page ADDR extraction matches pinned R_TTBR.ADDR encoding',int(decode['final_frame']['x'][16],16)==root)
    machine.u32(MMIO_VA+0x1000+11*4,9,origin='software ABI explicit TCR at mapped DART instance2 / SID11')
    tcr=run(machine,'complete target TCR read method',TCR,(DRIVER,2,11))
    record('native TCR address equals community offset1000 + SID*4',tcr['status']=='returned'
        and int(tcr['final_frame']['x'][0],16)==9 and original.hw.R_TCR(9).FOUR_LEVELS==1)
    # A genuine missing virtual table byte pauses the target LDR, then resumes
    # from exactly that instruction. The table contents remain external inputs.
    snapshot=machine.snapshot()
    incomplete=TargetMethods(kernel)
    for row in snapshot['memory']:
        a=int(row['address'],16);data=bytes.fromhex(row['data'])
        if TABLE_VA<=a<TABLE_VA+(top-root):continue
        incomplete.supply(a,data,origin=row['origin'])
    stopped=run(incomplete,'native lookup missing table VA',LOOKUP,(CONTEXT,0,iova>>14,3))
    record('lookup stops at actual table LDR with a CPU VA requirement',stopped['status']=='pending' and stopped['pending']['kind']=='missing_bytes'
        and TABLE_VA<=int(stopped['pending']['first_missing'],16)<TABLE_VA+(top-root))
    save(output/'missing-table-frame.json',incomplete.snapshot())
    incomplete=TargetMethods.restore(kernel,json.loads(json.dumps(incomplete.snapshot())))
    for block in table_blocks:
        pa=int(block['physical_address'],16)
        incomplete.supply(TABLE_VA+pa-root,bytes.fromhex(block['data']),origin='software ABI explicit missing CPU VA backing')
    resumed=incomplete.resume();resumed['name']='resume exact target missing-table Frame';runs.append(resumed)
    record('serialized target Frame resumes original table load to return',resumed['status']=='returned'
        and int(resumed['initial_frame']['pc'],16)==int(stopped['final_frame']['pc'],16))
    # No native PA->VA conversion is synthesized if the declared direct window
    # is unavailable; retain the call ABI to the actual kernel dependency.
    machine.u32(child+0x14,9)
    external=run(machine,'native PA-to-VA dependency',LOOKUP,(CONTEXT,0,iova>>14,3))
    record('missing native physical-to-virtual conversion remains a real call boundary',external['pending']['kind']=='native_call_dependency'
        and external['pending']['target']==hex(B+0x8726c8c))
    save(output/'PA-to-VA-call-frame.json',machine.snapshot())
    save(output/'execution.json',runs)
    save(output/'cases.json',cases)
    save(output/'final-frame.json',machine.snapshot())
    report=dict(status='PASS',new_cases=len(cases),old_community_cases_executed=0,
        target_words_visited=sum(len(r['words'])for r in runs),
        full_methods=[hex(a)for a in (ALLOC,LEVELS,LOOKUP,TTBR,TCR)],
        finite_components=[dict(entry=hex(PRODUCER),end=hex(PRODUCED)),dict(entry=hex(TTBR_DECODE),end=hex(B+0x964cbf0))],
        produced_context=hex(child),produced_root_pte=hex((root>>4)|1),native_Bus_writes=0,
        next_dependency='actual caller IOMMU context/arena, mapping PA-to-VA lifecycle and protected register operations; no native live TCR/TTBR or tables supplied')
    save(output/'checks.json',report)
    print(json.dumps(report))


def page_shift_check(kernel,source_root,fixture,output):
    """New original field-writer -> TTBR consumer check using saved RAM."""
    save(output/'page-shift-experiment.json',dict(
        hypothesis='the target initializer really produces page shift14 and its TTBR.ADDR consumer reads this field',
        expected='execute MOV/STR at964bdc4, then UBFX/LDR/LSL at9656208; physical root agrees with unchanged m1n1',
        reject='supply the page-shift field as an expected result or run old cases'))
    state=json.loads((output/'final-frame.json').read_text())
    machine=TargetMethods.restore(kernel,state)
    original=OriginalSource(source_root)
    # Deliberately remove the old value from the saved object; the original
    # initializer's STR must produce14 before the consumer can read it.
    machine.u32(DRIVER+0x9a8,0xcccccccc,origin='software ABI pre-writer sentinel')
    writer=machine.invoke(PAGE_SHIFT_WRITE,(DRIVER,),stop_pcs=(B+0x964bdcc,))
    assert writer['status']=='component_boundary' and machine.value(DRIVER+0x9a8,4)==14
    assert any(e['kind']=='write' and e['pc']==hex(B+0x964bdc8)
        and e['address']==hex(DRIVER+0x9a8) and e['value']=='0xe' for e in writer['events'])
    raw_ttbr=machine.value(MMIO_VA+0x1400+11*4,4)
    consumer=machine.invoke(TTBR_CONSUME,registers={0:raw_ttbr,19:DRIVER},stop_pcs=(B+0x9656214,))
    expected=original.hw.R_TTBR(raw_ttbr).ADDR<<14
    assert consumer['status']=='component_boundary' and int(consumer['final_frame']['x'][8],16)==expected
    assert any(e['kind']=='read' and e['address']==hex(DRIVER+0x9a8)
        and e['value']=='0xe'for e in consumer['events'])
    save(output/'page-shift-source-words.json',[r for r in machine.sources
        if r['entry'] in (hex(PAGE_SHIFT_WRITE),hex(TTBR_CONSUME))])
    save(output/'page-shift-execution.json',[writer,consumer])
    save(output/'page-shift-final-frame.json',machine.snapshot())
    report=dict(status='PASS',new_cases=2,previous_cases_executed=0,
        target_words_visited=sum(len(r['words'])for r in (writer,consumer)),
        produced_page_shift=machine.value(DRIVER+0x9a8,4),decoded_TTBR_PA=hex(expected),
        native_Bus_writes=0)
    save(output/'page-shift-checks.json',report)
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','source-root','fixture','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--phase',choices=('main','page-shift'),default='main')
    args=vars(p.parse_args());phase=args.pop('phase')
    (check if phase=='main' else page_shift_check)(**args)
