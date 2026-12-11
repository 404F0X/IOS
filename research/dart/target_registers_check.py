"""Execute only new DART ops/register-production cases on explicit method ABI."""
import argparse
import json
from pathlib import Path
import struct
from target_driver import view,read,save,macho,map_va
from target_driver_check import TargetMethods,B,STACK,CONTEXT,DRIVER
from community import OriginalSource

S=0xfffffff027000000
GETTER=B+0x816b864
PUBLISH=B+0x814b9c4
CALLER=B+0x964abe8
REQUEST=B+0x9651308
DISPATCH=B+0x816b874
STORE=S+0x7e06c
POST=S+0x7e150
SP_CONTEXT=0x74000000
SP_CHILD=0x74002000
MAP_SLOT=0x74003000
REG_VA=0x76000000
CPU=0x77000000
FEATURE=0x77002000


class RegisterMethods(TargetMethods):
    def __init__(self,kernel,sptm=None):
        super().__init__(kernel)
        self.kernel=Path(kernel)
        self.sptm=Path(sptm) if sptm else self.kernel.parents[3]/'firmware/sptm.t8132.release.im4p.payload'
        self.calls=[];self.arch={}
        for member,windows in (
            ('com.apple.kernel',((GETTER,B+0x816b874),(B+0x814b960,B+0x814ba18),
                (B+0x814bbf8,B+0x814bc94),(DISPATCH,B+0x816bd0c),
                (B+0x8727654,B+0x8727668),(B+0x816ec8c,B+0x816ed48),
                (B+0x816f05c,B+0x816f2ac))),
            ('com.apple.driver.AppleT8110DART',((CALLER,B+0x964ac04),(REQUEST,B+0x9651330)))):
            raw,parsed,identity,_=view(kernel,member)
            for a,z in windows:self.code_window(a,read(raw,parsed,a,z-a),identity['id'],parsed['uuid'])
            if member=='com.apple.kernel':
                self.supply(B+0x7a65ad0,read(raw,parsed,B+0x7a65ad0,0x50),origin='immutable raw actual-getter ops fixups; not runtime signed pointers')
                self.supply(B+0x816bd0c,read(raw,parsed,B+0x816bd0c,13*4),origin='immutable native DART opcode jump table')
        raw=self.sptm.read_bytes();parsed=macho(raw)
        for a,z in ((STORE,S+0x7e150),(S+0x7edfc,S+0x7ee94)):
            self.code_window(a,raw[map_va(parsed,a,z-a):][:z-a],'target SPTM finite ABI','see image-receipt.json')

    def code_window(self,a,data,member,uuid):
        from capstone import Cs,CS_ARCH_ARM64
        words=list(Cs(CS_ARCH_ARM64,0).disasm(data,a))
        assert len(words)*4==len(data)
        self.supply(a,data,origin='original target '+member)
        for i in words:self.code[i.address]=[i.bytes.hex(),i.mnemonic,i.op_str]
        self.sources.append(dict(member=member,uuid=uuid,entry=hex(a),end=hex(a+len(data)),
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in words]))

    def _instruction(self,uc,pc,size,arg):
        if pc in self.stop_pcs:return super()._instruction(uc,pc,size,arg)
        row=self.code.get(pc)
        if row:
            word,mnemonic,op=row
            if mnemonic in ('blraa','blraaz','braa','braaz'):
                self.trace.append([hex(pc),*row])
                names=[x.strip()for x in op.split(',')]
                target=uc.reg_read(self.regs[int(names[0][1:])])
                self._stop('native_authenticated_call',target_raw=hex(target),instruction=mnemonic,
                    modifier=hex(uc.reg_read(self.regs[int(names[1][1:])]))if len(names)>1 else '0x0')
                return
            if mnemonic=='autibsp':
                self.trace.append([hex(pc),*row]);self.events.append(dict(kind='software_ABI_PAC_exit',pc=hex(pc)))
                uc.reg_write(self.PC,pc+4);return
            if mnemonic=='mrs':
                self.trace.append([hex(pc),*row]);register,name=[x.strip()for x in op.split(',')]
                if name not in self.arch:self._stop('missing_arch_input',register=name);return
                value,origin=self.arch[name]
                self.events.append(dict(kind='software_ABI_arch_input',pc=hex(pc),register=name,value=hex(value),origin=origin))
                uc.reg_write(self.regs[int(register[1:])],value);uc.reg_write(self.PC,pc+4);return
            if mnemonic in ('ret','retab','retaa') and self.calls:
                self.trace.append([hex(pc),*row]);self.calls.pop()
                uc.reg_write(self.PC,uc.reg_read(self.regs[30]));return
            if mnemonic=='bl' and int(op.lstrip('#'),16) in self.code:self.calls.append(pc+4)
        return super()._instruction(uc,pc,size,arg)

    def invoke(self,*args,**kwargs):
        self.calls=[]
        return super().invoke(*args,**kwargs)

    def snapshot(self):
        state=super().snapshot();state['calls']=[hex(x)for x in self.calls];state['arch']=self.arch
        state['sptm_image']=str(self.sptm)
        return state

    @classmethod
    def restore(cls,kernel,state):
        obj=super().restore(kernel,state)
        obj.calls=[int(x,16)for x in state.get('calls',[])]
        obj.arch=state.get('arch',{})
        return obj


def check(kernel,sptm,source_root,prior,output):
    import hashlib
    from uuid import UUID
    output.mkdir(parents=True,exist_ok=True)
    save(output/'execution-experiment.json',dict(
        hypothesis='the native getter produces DART-specific ops, and original SPTM stores produce TCR and TTBR from its own child flags/root descriptor',
        expected='ops7a65ad0 and callback816b874; actual protected-call stop and actual TCR/TTBR stores with explicit software ABI only',
        reject='claim static authenticated pointers live, copy kernel child flags into a native SPTM object, invent protected-call return or completed hardware state'))
    raw=sptm.read_bytes();pos=32;uuid=None
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        cmd,n=struct.unpack_from('<II',raw,pos)
        if cmd==0x1b:uuid=str(UUID(bytes=raw[pos+8:pos+24]))
        pos+=n
    save(output/'image-receipt.json',dict(image=str(sptm),uuid=uuid,sha256=hashlib.sha256(raw).hexdigest(),
        build='existing21G101targetSPTM; paired21G93KC hardware transition not executed'))
    original=OriginalSource(source_root)
    machine=RegisterMethods(kernel,sptm);runs=[];cases=[]
    def record(name,result,condition=True):
        if not condition:save(output/'failed-new-case.json',dict(name=name,result=result))
        assert condition,name
        result['name']=name;runs.append(result);cases.append(dict(name=name,status='PASS'))
        return result
    machine.supply(DRIVER,b'\0'*0x1000,origin='explicit software driver method ABI')
    machine.u64(DRIVER+0xc30,0x12340000)
    # Execute the real caller's BL getter, then its generic initializer call.
    r=machine.invoke(CALLER,registers={19:DRIVER})
    record('actual driver caller obtains DART ops and pauses at constructor authentication',r,
        r['pending']['kind']=='native_authenticated_call' and r['final_frame']['x'][0]==hex(B+0x7a65ad0)
        and int(r['final_frame']['x'][3],16)==0x928 and int(r['final_frame']['x'][17],16)==0x7813)
    save(output/'constructor-auth-frame.json',machine.snapshot())
    # Consume the saved return-site ABI of the generic initializer. This is
    # explicitly conditional on a successful native constructor, not its result.
    machine.u64(STACK+0xff00+0x20,CONTEXT,origin='explicit post-constructor software ABI child pointer')
    r=machine.invoke(PUBLISH,registers={19:DRIVER+0xc50,20:0x12340000,21:B+0x7a65ad0,29:STACK+0xff50},stop_pcs=(B+0x814b9d8,))
    # Restore-frame bytes are caller inputs; stop immediately after publication.
    # A missing destination above is retained and supplied before retrying.
    if r['pending']:
        assert r['pending']['kind']=='missing_write_destination'
        machine.supply(CONTEXT,b'\0'*0x1000,origin='explicit post-constructor software ABI context backing')
        r=machine.resume()
    record('generic initializer original stores publish selected ops and driver context',r,
        machine.value(CONTEXT)==B+0x7a65ad0 and machine.value(DRIVER+0xc50)==CONTEXT)
    # Target request bytes are produced by its original REV64 and STR.
    packet=0x78000000
    machine.supply(packet,b'\0'*0x40,origin='explicit software original command metadata ABI')
    machine.u32(packet+0x10,0x44);machine.u32(packet+0x14,11)
    r=machine.invoke(REQUEST,registers={19:DRIVER,20:packet})
    record('original request producer reaches selected ops authentication',r,
        r['pending']['kind']=='native_authenticated_call' and r['pending']['pc']==hex(B+0x814bc40)
        and machine.value(STACK+0xff00+0xa0)==(0x44<<32|11))
    frame=json.loads(json.dumps(machine.snapshot()))
    save(output/'request-ops-auth-frame.json',frame)
    # No authenticated pointer is manufactured. Enter the recovered callback
    # as a separate explicit function ABI using the existing request bytes.
    args=[int(x,16)for x in r['final_frame']['x'][:6]]
    machine.u32(CONTEXT+0xa4c,0x201)
    machine.supply(CONTEXT+0xa4e,b'\x07',origin='explicit software DART instance handle ABI')
    r=machine.invoke(DISPATCH,args)
    record('actual DART opcode8111 dispatch forms class3 request9 and stops at native gate',r,
        r['pending']['kind']=='missing_bytes' and r['pending']['pc']==hex(B+0xa8c8cc4)
        and r['final_frame']['x'][0]=='0x7' and r['final_frame']['x'][1]=='0xb'
        and r['final_frame']['x'][2]=='0x44' and int(r['final_frame']['x'][16],16)==0x300000009)
    save(output/'protected-request-frame.json',machine.snapshot())
    for target in (B+0x816ec8c,B+0x816f05c):
        r=machine.invoke(target,args)
        record('old static candidate rejects opcode8111 '+hex(target),r,
            r['status']=='returned' and r['final_frame']['x'][0]=='0x12')
    # Separate target SPTM function ABI. Its private layout is not populated
    # from the kernel context: context+168 and child+18 are distinct objects.
    machine.supply(SP_CONTEXT,b'\0'*0x1000,origin='explicit software SPTM IOMMU object ABI')
    machine.supply(SP_CHILD,b'\0'*0x40,origin='explicit software SPTM child ABI; native producer unresolved')
    machine.u64(SP_CONTEXT+0x168,SP_CHILD)
    machine.u32(SP_CONTEXT+0xa2c,1)
    machine.u64(MAP_SLOT,REG_VA,origin='explicit software SPTM mapped register CPU VA slot')
    machine.u64(SP_CONTEXT+8,REG_VA)
    root=0x900000000
    machine.u64(SP_CHILD,int(original.hw.PTE(OFFSET=root>>14,VALID=1)))
    machine.u32(SP_CHILD+0x18,int(original.hw.R_TCR(TRANSLATE_ENABLE=1,FOUR_LEVELS=1)))
    machine.u32(STACK+0xff00+0x100-0x5c,0)
    machine.supply(REG_VA+0x1000,b'\xcc'*4,origin='explicit software register write destination, initial value unused')
    machine.supply(REG_VA+0x1400,b'\xcc'*4,origin='explicit software register write destination, initial value unused')
    r=machine.invoke(STORE,registers={0:MAP_SLOT,10:SP_CHILD,19:SP_CONTEXT,20:0,21:0,26:SP_CONTEXT+0xa2c,29:STACK+0x10000},stop_pcs=(POST,))
    record('actual SPTM TCR store pauses at missing CPU architectural input',r,
        r['pending']['kind']=='missing_arch_input' and r['pending']['pc']==hex(S+0x7e0a8)
        and machine.value(REG_VA+0x1000,4)==9 and machine.value(REG_VA+0x1400,4)==0xcccccccc)
    save(output/'SPTM-missing-CPU-frame.json',machine.snapshot())
    # Resume exact PC with a labelled software CPU context, no completion bits.
    machine=RegisterMethods.restore(kernel,json.loads(json.dumps(machine.snapshot())))
    machine.arch['s3_6_c15_c11_1']=[CPU,'explicit software SPTM CPU-frame ABI']
    machine.u64(CPU+0xdf8,FEATURE)
    machine.u64(FEATURE+0x18,0,origin='explicit software CPU feature ABI bit36=0; not a device completion flag')
    r=machine.resume()
    record('serialized SPTM frame resumes to actual TTBR store',r,
        r['status']=='component_boundary' and machine.value(REG_VA+0x1400,4)==int(original.hw.R_TTBR(ADDR=root>>14,VALID=1)))
    # Newly produced TCR/TTBR are consumed by a complete original SPTM checker.
    for offset,expected in ((0x1000,9),(0x1400,int(original.hw.R_TTBR(ADDR=root>>14,VALID=1)))):
        r=machine.invoke(S+0x7edfc,(SP_CONTEXT,0,offset,expected))
        record('complete original register consumer validates produced '+hex(offset),r,r['status']=='returned')
    save(output/'source-words.json',machine.sources)
    save(output/'execution.json',runs)
    save(output/'cases.json',cases)
    save(output/'final-frame.json',machine.snapshot())
    stores=[dict(run=r['name'],**e)for r in runs for e in r['events']if e['kind']=='write']
    save(output/'store-sequence.json',stores)
    report=dict(status='PASS',new_cases=len(cases),old_cases_executed=0,
        target_words_visited=sum(len(r['words'])for r in runs),store_events=len(stores),
        actual_driver_ops='0xfffffe0007a65ad0',actual_callback='0xfffffe000816b874',
        TCR=dict(pc=hex(S+0x7e0a0),value=hex(machine.value(REG_VA+0x1000,4))),
        TTBR=dict(pc=hex(S+0x7e0d4),value=hex(machine.value(REG_VA+0x1400,4))),
        native_Bus_writes=0,live_ops_authentication_executed=False,
        unresolved='native authenticated ops/constructor and protected transition; kernel child+14 to private SPTM child+18 producer')
    save(output/'checks.json',report)
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','sptm','source-root','prior','output'):p.add_argument('--'+n,type=Path,required=True)
    check(**vars(p.parse_args()))
