"""Continue the actual94920 runtime entry on its own reset-produced MMU."""
from __future__ import annotations
import argparse
import ctypes as C
import inspect
import json
import subprocess
from pathlib import Path
import mmu_bootstrap as boot

pool=boot.pool
RUNTIME=((0x94920,0x94AC0),(0x93544,0x93974),(0xA55E8,0xA5600),
         (0x951C0,0x95300),(0x95344,0x95430),(0xA5794,0xA57B0),(0x95A0,0x9600),
         (0xA54A4,0xA54AC))


class Architecture(boot.Architecture):
    banked_sp=True
    def operation(self,pc,word,a,b):
        expected,mnemonic,operands=self.sites[pc]
        if mnemonic=='msr' and operands.startswith('spsel,'):
            assert expected==word
            selected=int(operands.split('#')[1],0)
            outgoing=self.values['spsel']
            value=self.values.get('sp_el'+str(selected))
            if value is None:
                if not self.inputs.get('dead_sp_overwrite_window'):
                    raise KeyError(('unknown selected stack bank',selected,hex(pc)))
                assert pc==0x9495C and outgoing==0 and selected==1
                assert self.values['daifset']&3==3
                # Opaque is held only until the immediately following pure SP
                # write. It never becomes a known SP_EL1 or a memory address.
                result=a
                self.values['sp_current_opaque']=True
                self.values['sp_overwrite_witness']=False
            else:
                if self.values.get('sp_current_opaque'):
                    assert pc==0x94964 and self.values['sp_overwrite_witness']
                result=value
                self.values['sp_current_opaque']=False
            self.values['sp_el'+str(outgoing)]=a
            self.values['spsel']=selected
            self.events.append(dict(pc=hex(pc),word=hex(word),mnemonic=mnemonic,operands=operands,
                outgoing_SP=hex(a),selected_SP=None if value is None else hex(value),
                selected_SP_known=value is not None))
            return result
        return super().operation(pc,word,a,b)


class Memory(boot.BootMemory):
    def fetch(self,address):
        if self.arch.values.get('sp_current_opaque'):
            if address==0x94960:
                # Exact ADD SP,X8,#0, with no old-SP operand.
                assert self.code[address]==bytes.fromhex('1f010091')
                self.arch.values['sp_overwrite_witness']=True
            elif address==0x94964:
                assert self.arch.values['sp_overwrite_witness']
            else:raise KeyError(('unknown stack bank would escape its pure overwrite',hex(address)))
        return super().fetch(address)


def discover(args):
    raw=args.payload.read_bytes();image=pool.macho(raw)
    assert image['uuid']==boot.UUID
    md=boot.Cs(boot.CS_ARCH_ARM64,0)
    rows=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for lo,hi in RUNTIME
          for i in md.disasm(pool.read_va(raw,image['segments'],lo,hi-lo),lo)]
    args.output.mkdir(parents=True,exist_ok=True)
    addresses=(0xDA894,0xDA905,0xDA90E,0xDA9B7,0xDA9C7,0xD4120,0xD4128,0xB0170)
    sections=pool.image_sections(raw)
    data=[]
    for address in addresses:
        owner=[s for s in sections if int(s['address'],16)<=address<int(s['address'],16)+int(s['size'],16)]
        blob=pool.read_va(raw,image['segments'],address,32)
        data.append(dict(address=hex(address),bytes=blob.hex(),ascii=repr(blob),sections=owner))
    pool.write(args.output/'discovery.json',dict(UUID=image['uuid'],words=rows,data=data))
    for a,w,m,op in rows:
        if not 0x94920<=int(a,16)<0x94AC0:
            print(a,m,op)
    print(json.dumps(data,indent=2))


def build(args):
    namespace=dict(boot.__dict__,WINDOWS=boot.WINDOWS+RUNTIME)
    source=inspect.getsource(boot.build)
    source=source.replace("if instruction.mnemonic=='mrs':", """if instruction.mnemonic=='msr' and op.startswith('spsel,'):
                    body=f's->sp=archop(s,{word}U,s->sp,0);break;'
                elif instruction.mnemonic=='mrs':""")
    exec(compile(source,__file__+':same-word-builder','exec'),namespace)
    return namespace['build'](args,0)


class Runtime(boot.Bootstrap):
    def __init__(self,args):
        self.args,self.out=args,args.output
        self.out.mkdir(parents=True,exist_ok=True)
        self.saved,self.bus,parent_arch,self.frame,_=boot.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        assert self.frame.pc==0x94920 and not self.frame.error
        if self.bus.code_base:
            raise ValueError('runtime requires the reset to reach linked94920; nonzero code remains a strict parent fetch boundary')
        binding,self.map_directory=build(args)
        self.code,self.words,self.raw,self.image=binding
        assert all(self.code[pc]==word for pc,word in self.bus.code.items())
        self.bus.code=self.code
        self.arch=Architecture(self.words)
        self.arch.restore(parent_arch.state())
        self.arch.values['sp_el0']=int(self.frame.sp)
        self.bus.__class__=Memory
        self.bus.arch=self.arch
        self.abi=pool.load_abi(args.artifact_root)
        self.engine=self.abi.Native(self.bus,self.arch,self.frame,self.map_directory/'map.so')
        self.rows,self.inputs=[],[]
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],
            code_base=hex(self.bus.code_base),data_delta=hex(self.bus.data_delta),
            same_machine_parent=str(args.parent),entry='actual94920, reached by originalreset228..688',
            physical_tables='same reset-produced root and tables, no old runtime mapping RAM'))


def processor_cases(args,n,reference):
    """Fork only this own pending function call, preserving the native MRS."""
    import copy
    cases=((0x610F0010,0),(0x610F00D0,0),(0x610F0150,0),(0x610F2000,0),
           (0x610F0300,1),(0x610F0140,2),(0x610F1200,2),(0x610F0400,3),
           (0x410FD034,0),(0x610F0010,4))
    reference.rtkit_processor_info.argtypes=[C.c_uint64,C.c_uint64,C.c_void_p]
    reference.rtkit_processor_info.restype=C.c_int
    result=[]
    for midr,cluster in cases:
        c=copy.copy(n);c.out=n.out/('processor-'+hex(midr)[2:]+'-cluster-'+str(cluster))
        c.out.mkdir(exist_ok=True)
        c.arch=Architecture(n.words);c.arch.restore(n.arch.state())
        c.arch.inputs.update(midr_el1=midr,mpidr_el1=cluster<<16)
        c.bus=Memory(n.raw,n.bus.code_base,n.bus.data_delta,c.arch);c.bus.code=n.code
        c.bus.bytes=dict(n.bus.bytes);c.bus.initialized_data=n.bus.initialized_data
        c.bus.mmio_input=n.bus.mmio_input
        c.frame=pool.restore_frame(c.abi,pool.frame_json(n.frame),int(n.frame.error),int(n.frame.detail))
        c.engine=c.abi.Native(c.bus,c.arch,c.frame,c.map_directory/'map.so')
        c.rows,c.inputs=[],[dict(role='PROCESSOR_IDENTIFICATION_FUNCTION_ABI',MIDR=hex(midr),MPIDR=hex(cluster<<16),
            native_device_value=False,parent='own pending95354, caller SP/FP/LR preserved',hardware_operations=0)]
        output=(C.c_uint32*2)(0xCCCCCCCC,0xCCCCCCCC)
        diagnostic=reference.rtkit_processor_info(midr,cluster<<16,output)
        pointer=int(c.frame.x[0])
        end=0xA5324 if diagnostic else 0x95204
        f=c.stage('actual-processor-identification',end)
        assert not f.error and f.pc==end
        assert bytes(output)==b''.join(c.bus.physical(c.bus.translate(pointer+j,'r'),1) for j in range(8))
        row=dict(status='PASS',MIDR=hex(midr),MPIDR=hex(cluster<<16),diagnostic=bool(diagnostic),
            output=list(output),whole8B_C=True,caller_returned=not diagnostic,
            new_original_instructions=sum(r['instructions'] for r in c.rows))
        pool.write(c.out/'checks.json',row);result.append(row)
    return result


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    saved=pool.read(directory/('checkpoint.json.gz' if stage is None else stage+'.json.gz'))
    current=pool.read(directory/'checkpoint.json.gz')
    source=pool.read(directory/'source.json')
    arch=Architecture(source['words']);arch.restore(saved['architecture'])
    bus=Memory(payload.read_bytes(),int(source.get('code_base','0'),16),
               int(source.get('data_delta','0'),16),arch)
    bus.bytes=boot.unpack(saved['ram_overlay'])
    bus.code={int(a,16):bytes.fromhex(w) for a,w,_,_ in source['words']}
    # Each epoch's file-data admission is part of its input history.
    if stage=='actual-runtime-unpatched-patchbay-prefix' or stage is None:
        bus.initialized_data=tuple(tuple(r) for r in current['file_data_ranges'])
    bus.mmio_input=saved['mmio_input'];bus.mmio_writes=saved['mmio_writes']
    bus.fetches,bus.walk_count=saved['fetches'],saved['walk_count']
    abi=pool.load_abi(artifact_root)
    f=pool.restore_frame(abi,saved['frame'],saved['error'],int(saved['detail'],16))
    return saved,bus,arch,f,abi.Native(bus,arch,f,directory/'map-0/map.so')


def physical_layout(n,reference,stack_start,stack_size,patchbay,size):
    """Check relocated backing against an independent walk of parent tables."""
    table_base=n.bus.data_delta+boot.TABLE_BEGIN
    parent=boot.unpack(n.saved['ram_overlay'])
    tables=bytes(parent[table_base+j] for j in range(boot.TABLE_SIZE))
    assert tables==bytes(n.bus.bytes[table_base+j] for j in range(boot.TABLE_SIZE))
    buffer=(C.c_ubyte*len(tables)).from_buffer_copy(tables)
    reference.rtkit_runtime_walk.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64,C.c_void_p,
                                          C.c_uint64,C.c_uint,C.POINTER(C.c_uint64)]
    reference.rtkit_runtime_walk.restype=C.c_int
    addresses=[(a,'w') for a in range(stack_start,stack_start+stack_size,0x4000)]
    addresses.extend(((stack_start+stack_size-1,'w'),(int(n.frame.x[0]),'w'),
                      (patchbay,'r'),(patchbay+0x34,'r'),(patchbay+size-1,'r'),
                      (0x95354,'x'),(int(n.arch.values['sp_el1']),'w')))
    rows=[]
    for address,kind in addresses:
        actual=C.c_uint64()
        assert reference.rtkit_runtime_walk(address,n.arch.values['ttbr0_el1'],table_base,
                    buffer,len(tables),kind=='w',C.byref(actual))==0
        assert actual.value==n.bus.translate(address,kind)
        rows.append(dict(virtual=hex(address),physical=hex(actual.value),access=kind))
    if n.bus.data_delta:
        assert not any(a in n.bus.bytes for a in range(stack_start,stack_start+stack_size))
        assert not any(a in n.bus.bytes for a in range(patchbay,patchbay+size))
        for address in (stack_start,patchbay):
            try:n.bus.physical(address,1)
            except KeyError:pass
            else:raise AssertionError(('untranslated physical alias admitted',hex(address)))
    return dict(status='PASS',entire_parent_table_unchanged_bytes=len(tables),
                independent_C_addresses=rows,zero_offset_alias_unpopulated=bool(n.bus.data_delta))


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    assert args.resume or not (args.output/'checks.json').exists(),'completed input exists'
    pool.write(args.output/'experiment.json',dict(
        hypothesis='runtime94920 consumes the reset-produced live TCR/TTBR and recursive tables, making runtime MMU inputs actual same-machine outputs rather than an identity-PAR assumption',
        expected='native94920 prefix and required target helpers execute with all memory/fetch through existing physical table walker; unknown boot/loader/hardware state stops strictly',
        input='own accepted early-reset checkpoint; no guest replay, no other Bus RAM/PAC/SP',
        boundaries='bootstrapCPU/physical layout remain declared software inputs from parent; unobserved native boot values are not inferred'))
    n=Runtime(args)
    f=n.stage('actual-runtime-entry-native-stack-boundary',0x94AC0)
    assert (f.error,f.pc,f.detail)==(1,0xA55E8,0xEAA10)
    parent_sp=int(n.saved['frame']['sp'],16)
    stack_size=int.from_bytes(pool.read_va(n.raw,n.image['segments'],0xB0170,4),'little')
    assert parent_sp==0xEAA70 and stack_size==0x10000
    stack_start=parent_sp-stack_size
    stack_physical=n.bus.translate(stack_start,'w')
    assert all(n.bus.translate(stack_start+j,'w')==stack_physical+j
               for j in range(0,stack_size,0x4000))
    assert n.bus.translate(parent_sp-1,'w')==stack_physical+stack_size-1
    assert not any(a in n.bus.bytes for a in range(stack_physical,stack_physical+stack_size))
    n.bus.put(stack_physical,b'\xCC'*stack_size)
    n.inputs.append(dict(role='EXPLICIT_RAW_BOOT_STACK_BACKING',virtual_base=hex(stack_start),
        physical_base=hex(stack_physical),size=stack_size,
        source='actualreset SP and literalB0170 size; raw poison, subsequent stores are originalinstructions'))
    f=n.stage('actual-runtime-prologue-native-SP-EL1-boundary',0x94AC0)
    assert (f.error,f.pc)==(3,0x9495C)
    n.arch.inputs['dead_sp_overwrite_window']=True
    n.inputs.append(dict(role='UNOBSERVED_STACK_BANK_PURE_OVERWRITE',strict_frame='actual-runtime-prologue-native-SP-EL1-boundary.json.gz',
        window='9495c SPSel1;94960 MOV SP,X8;94964 SPSel0',
        unknown_value_supplied=False,asynchronous_events_in_window=False,
        outgoing_sp_el0=hex(int(f.sp)),new_sp_el1_source='94944..94958 actual ADR EAA70 plus target literalB0174=1000'))
    f=n.stage('actual-banked-SP-and-native-patchbay-boundary',0x94AC0)
    assert (f.error,f.pc,f.detail)==(1,0x94970,0xDA894)
    assert n.arch.values['sp_el1']==0xEBA70 and f.sp==parent_sp-0xA0
    section=next(s for s in pool.image_sections(n.raw) if s['name']=='_rtk_patchbay')
    lo=int(section['address'],16);size=int(section['size'],16)
    patchbay_physical=n.bus.translate(lo,'r')
    assert n.bus.translate(lo+size-1,'r')==patchbay_physical+size-1
    n.bus.initialized_data+=((patchbay_physical,patchbay_physical+size),)
    n.inputs.append(dict(role='EXPLICIT_UNPATCHED_FILE_PATCHBAY_COMPONENT',section=section,
        virtual_base=hex(lo),physical_base=hex(patchbay_physical),
        source='target file template; AP-patched/live patchbay contents and transport remain unknown'))
    f=n.stage('actual-runtime-unpatched-patchbay-prefix',0x94AC0)
    assert (f.error,f.pc)==(3,0x95354)
    shared=args.output/'reference.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(shared),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    reference=C.CDLL(str(shared.resolve()))
    stacks=(C.c_uint64*5)()
    reference.rtkit_runtime_stacks.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64,C.c_void_p]
    reference.rtkit_runtime_stacks(parent_sp,0xEAA70,0x1000,stacks)
    banked=pool.read(n.out/'actual-banked-SP-and-native-patchbay-boundary.json.gz')
    assert list(stacks)==[int(banked['frame']['sp'],16),banked['architecture']['values']['sp_el1'],
                          banked['architecture']['values']['spsel'],3,0]
    classified=processor_cases(args,n,reference)
    result=dict(status='PASS_STRICT_RUNTIME_BOUNDARY',new_original_instructions=sum(r['instructions'] for r in n.rows),
        code_base=hex(n.bus.code_base),data_delta=hex(n.bus.data_delta),
        stages=n.rows,inputs=n.inputs,pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),
        parent_guest_replay=0,old_config_RAM_loaded=False)
    result.update(independent_C_banked_stack=True,processor_classification=classified,
                  processor_original_instructions=sum(c['new_original_instructions'] for c in classified),
                  native_MIDR_supplied=False,native_runtime_advanced_after_MIDR=False)
    result['physical_layout']=physical_layout(n,reference,stack_start,stack_size,lo,size)
    pool.write(n.out/'checks.json',result)
    pool.write(n.out/'checkpoint.json.gz',dict(frame=pool.frame_json(f),error=int(f.error),detail=hex(f.detail),
        ram_overlay=pool.pack_overlay({},n.bus.bytes),architecture=n.arch.state(),mmio_input=n.bus.mmio_input,
        mmio_writes=n.bus.mmio_writes,fetches=n.bus.fetches,walk_count=n.bus.walk_count,
        file_data_ranges=n.bus.initialized_data,check=result))
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
                         ('artifact-root','../recovered-artifacts'),('base-map','../../ane-target-task/dma-map'),
                         ('parent','../../ane-mmu-bootstrap/code-0-data-0-PARange-2'),
                         ('output','../../ane-mmu-runtime-boot')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--discover',action='store_true')
    p.add_argument('--resume',action='store_true')
    args=p.parse_args()
    if args.discover:discover(args)
    else:run(args)
