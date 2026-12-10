"""New independent AVD method inputs: original A64, generic map, readable C."""
import argparse
import ctypes as C
import gzip
import importlib.util
import json
from pathlib import Path
import sys
from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,
    UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED)
from unicorn import arm64_const as A
from accessor import State,NeedInput,blend,virtual_target
import general_descriptor as d
from general_descriptor_build import build,B
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from sptm.owner_pac import qarma,authenticate48

OBJECT,RANGES,LENGTH,STACK,STACK_SIZE=0x200000,0x210000,0x220000,0x600000,0x4000
SP,RETURN=STACK+STACK_SIZE-0x100,0x7FFF5000
VTABLE=B+0x7A9B580
# Public values belonging only to these new AVD LAB inputs. No ANE state/key.
KEYS={'IA':(0x6389BACDEF012457,0xF1B3D597284A6C0E),
      'IB':(0xC48E26A15B7D390F,0x175B9FD32C60A4E8),
      'DA':(0x9173B5D7F90A2C4E,0xE1C3A587694B2D0F)}


def sign(pointer,modifier,key):
    lo,hi=KEYS[key]
    return qarma.sign_canonical48(pointer,modifier,lo,hi,algorithm='qarma5',version='base')


def fixture(name,dma_target):
    st=State(provenance='independent finite AVD descriptor method LAB input; no live AVD instance claimed')
    def put(a,n,v):
        for i,byte in enumerate(v.to_bytes(n,'little')):st.memory[a+i]=byte
    for n in range(STACK_SIZE):st.memory[STACK+n]=0xCC
    flags=0x50 if name=='type50-callback'else 0x20
    options=0 if name=='default-DMA'else 0x800 if name=='mapper-none-DMA'else 0x2000
    offset=0x500 if name=='boundary-length-clear'else 0x180
    put(d.GUARD,8,0x47B09A63C51200EF)
    put(d.MAPPER,8,0x230000 if name=='mapper-none-DMA'else 0)
    put(OBJECT+0x20,4,flags);put(OBJECT+0x50,8,0x500)
    put(OBJECT+0x60,8,RANGES);put(OBJECT+0x68,4,4)
    put(LENGTH,8,0xDEADBEEFDEADBEEF)
    ranges=[(0x410000000,0x100),(0x420000000,0x200),(0x420000200,0x100),(0x430000000,0x100)]
    for n,(address,size)in enumerate(ranges):put(RANGES+n*16,8,address);put(RANGES+n*16+8,8,size)
    raw_vptr=sign(VTABLE,blend(OBJECT,0xCDA1),'DA')
    put(OBJECT,8,raw_vptr)
    raw_dma=sign(dma_target,blend(VTABLE+0x90,0xA8A7),'IA')
    put(VTABLE+0x90,8,raw_dma)
    raw_method=sign(d.ENTRY,blend(VTABLE+0x98,0x649A),'IA')
    put(VTABLE+0x98,8,raw_method)
    st.authentications=[dict(key=k,raw=raw,modifier=m,result=result)for k,raw,m,result in (
        ('DA',raw_vptr,blend(OBJECT,0xCDA1),VTABLE),
        ('IA',raw_dma,blend(VTABLE+0x90,0xA8A7),dma_target),
        ('IA',raw_method,blend(VTABLE+0x98,0x649A),d.ENTRY))]
    return st,(OBJECT,offset,LENGTH,options)


class Bus:
    def __init__(self,state):self.state=state;self.pc=0;self.code={};self.events=[]
    def read(self,address,width):
        self.failed_beat=(address,width)
        try:return self.state.load(address,width,self.pc).to_bytes(width,'little')
        except NeedInput as exc:raise KeyError(exc.detail)from exc
    def write(self,address,value):
        self.failed_beat=(address,len(value))
        if any(address+n not in self.state.memory for n in range(len(value))):raise KeyError(('unbacked store',address))
        self.state.store(address,len(value),int.from_bytes(value,'little'),self.pc)
    def emit(self,row):self.events.append(row);return True
    def atomic_begin(self):raise AssertionError('method contains no atomic')
    def atomic_end(self):pass


class Architecture:
    def __init__(self,state,words):self.state=state;self.words=words;self.events=[]
    def operation(self,pc,word,pointer,modifier):
        expected,op=self.words[pc]
        assert word==expected
        key='IB'if op in ('pacibsp','retab')else 'DA'if op=='autda'else 'IA'
        if op=='pacibsp':value=sign(pointer,modifier,key)
        else:
            lo,hi=KEYS[key]
            value,matched=authenticate48(pointer,modifier,lo,hi,algorithm='qarma5',version='base')
            if not matched:raise KeyError(('AVD LAB authentication failure',hex(pc)))
            if key!='IB':assert self.state.authenticate(key,pointer,modifier,pc)==value
        self.events.append(dict(pc=hex(pc),operation=op,key=key,software_LAB=True,hardware_binding=False))
        return value


def snapshot(frame):
    return dict(x=[hex(v)for v in frame.x],sp=hex(frame.sp),pc=hex(frame.pc),
        nzcv=hex(frame.nzcv),q=bytes(frame.q).hex(),error=int(frame.error),detail=hex(frame.detail))


def nonstack(st):return {a:v for a,v in st.memory.items()if not STACK<=a<STACK+STACK_SIZE}


def accesses(st):
    return [(r['op'],r['pc'],r['address']+n,v)for r in st.trace if r['op']in ('load','store')
        and d.ENTRY<=r['pc']<d.END
        for n,v in enumerate(r['value'].to_bytes(r['width'],'little'))
        if not STACK<=r['address']+n<STACK+STACK_SIZE]


def original(name,dma_target,code,sites,initial,expected,expected_state):
    st,args=fixture(name,dma_target);bus=Bus(st);arch=Architecture(st,sites)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages=set()
    def admit(a,n=1):
        for page in range(a&~0xfff,((a+n-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in code.items():admit(pc,4);uc.mem_write(pc,word)
    for page in {a&~0xfff for a in st.memory}:admit(page)
    stop=int(expected['pc'],16);admit(stop,4)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    count=0
    def instruction(machine,pc,width,user):
        nonlocal count
        if pc==stop:machine.emu_stop();return
        count+=1
        if pc not in sites:return
        word,op=sites[pc]
        if op in ('pacibsp','retab'):pointer,modifier=machine.reg_read(regs[30]),machine.reg_read(A.UC_ARM64_REG_SP)
        elif op=='autda':pointer,modifier=machine.reg_read(regs[word&31]),machine.reg_read(regs[word>>5&31])
        else:pointer,modifier=machine.reg_read(regs[word>>5&31]),machine.reg_read(regs[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if op=='pacibsp':machine.reg_write(regs[30],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif op=='autda':machine.reg_write(regs[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:
            if op=='blraa':machine.reg_write(regs[30],pc+4)
            machine.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,a,n,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC);data=bus.read(a,n)
        admit(a,n);machine.mem_write(a,data)
    def write(machine,kind,a,n,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC);bus.write(a,(value&((1<<(8*n))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,u:(admit(a,n)or True))
    for reg,value in zip(regs,initial['x']):uc.reg_write(reg,int(value,16))
    uc.reg_write(A.UC_ARM64_REG_SP,int(initial['sp'],16));uc.reg_write(A.UC_ARM64_REG_PSTATE,int(initial['nzcv'],16)<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(initial['q'])[n*16:n*16+16],'little'))
    uc.emu_start(int(initial['pc'],16),stop+4,count=100000)
    assert [hex(uc.reg_read(r))for r in regs]==expected['x'],(name,'GPR')
    assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==expected['pc']
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==expected['sp']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(expected['nzcv'],16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==expected['q']
    assert st.memory==expected_state.memory,(name,'original full RAM')
    assert accesses(st)==accesses(expected_state),(name,'original ordered reads/writes')
    return count


def save(path,frame,state,extra):
    rows=[];keys=sorted(state.memory);i=0
    while i<len(keys):
        j=i+1
        while j<len(keys)and keys[j]==keys[j-1]+1:j+=1
        rows.append(dict(address=hex(keys[i]),data_hex=bytes(state.memory[a]for a in keys[i:j]).hex()));i=j
    with gzip.open(path,'wt')as stream:json.dump(dict(frame=frame,memory=rows,
        authentications=state.authentications,trace=state.trace,**extra),stream,separators=(',',':'))


def check(q):
    root=Path(__file__).resolve().parents[2];artifacts=root.parent/'recovered-artifacts'
    output=q/'avd-descriptor';map_dir=output/'map'
    build(artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho',artifacts,output/'source.json',map_dir)
    library=d.build_library(output/'general_descriptor.so')
    receipt=json.loads((map_dir/'source-receipt.json').read_text());dma_target=receipt['target_DMA_operation_fixup']['target']
    words=receipt['functions'][0]['words'];code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(a,16):(int.from_bytes(bytes.fromhex(w),'little'),m)for a,w,m,o in words if m in ('pacibsp','retab','autda','blraa')}
    adapter=artifacts/'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1/adapter.py'
    spec=importlib.util.spec_from_file_location('avd_generic_Frame_ABI',adapter);abi=importlib.util.module_from_spec(spec);spec.loader.exec_module(abi)
    rows=[]
    for name in ('source-cross-merge','boundary-length-clear','default-DMA','type50-callback','mapper-none-DMA'):
        state,args=fixture(name,dma_target);frame=abi.Frame()
        frame.x[:]=[0x100+n for n in range(31)];frame.x[:4]=args
        frame.pc,frame.sp,frame.x[30]=d.ENTRY,SP,RETURN
        C.memset(C.addressof(frame.q),0xA5,C.sizeof(frame.q))
        initial=snapshot(frame);bus=Bus(state);arch=Architecture(state,sites)
        stop=abi.Native(bus,arch,frame,map_dir/'map.so').run(RETURN)
        final=snapshot(frame)
        if name in ('source-cross-merge','boundary-length-clear'):
            assert not frame.error and frame.pc==RETURN
            expected=(0x420000080,0x280)if name=='source-cross-merge'else (0,0)
            assert (frame.x[0],state.load(LENGTH,8,0))==expected
            state.trace.pop() # inspection is outside target execution
        else:
            assert frame.error==2 and frame.pc==(d.MEMORY_ENTRY_CALL if name=='type50-callback'else dma_target)
            assert state.load(LENGTH,8,0)==0;state.trace.pop()
        count=original(name,dma_target,code,sites,initial,final,state)
        readable,args=fixture(name,dma_target);missing=None;value=None
        try:
            if name=='source-cross-merge':
                d.bind_accessor(readable,stack_pointer=SP,library=library)
                target=virtual_target(readable,OBJECT,0x98,0x649A,B+0x865DE20,B+0x865DE2C,B+0x865DE30,B+0x865DE48)
                assert target==d.ENTRY
                value=readable.dispatch(target,args,B+0x865DE48,'descriptor_getPhysicalSegment')
            else:value=d.get_physical_segment(readable,*args,stack_pointer=SP,library=library)
        except NeedInput as exc:missing=exc.detail
        if name in ('source-cross-merge','boundary-length-clear'):
            assert missing is None and value==frame.x[0]
        else:
            assert missing['kind']=='service' and missing['target']==frame.pc
            if name=='type50-callback':assert missing['args']==[RANGES,0,SP-0xE0,SP-0xE0+8]
            else:
                assert missing['args']==[OBJECT,0x1000001,SP-0xE0+8,0x80]
                mapped=readable.load(SP-0xE0+0x20,1,0);readable.trace.pop()
                assert mapped==(0 if name=='mapper-none-DMA'else 1)
        assert nonstack(readable)==nonstack(state),(name,'readable C RAM')
        assert accesses(readable)==accesses(state),(name,'readable C ordered reads/writes')
        path=output/name;path.mkdir(exist_ok=True)
        save(path/'machine-checkpoint.json.gz',final,state,dict(initial_frame=initial,
            LAB='independent AVD QARMA5 profile; no live object or hardware PAC claim',architecture_events=arch.events))
        save(path/'readable-state.json.gz',None,readable,dict(required=missing))
        rows.append(dict(name=name,original_instructions=count,pc=final['pc'],address=None if value is None else hex(value),
            first_required=missing,full_original_Frame_and_RAM_equal=True,
            readable_C_nonstack_RAM_and_ordered_reads_writes_equal=True))
    # Exact target without its immediately preceding authenticated dispatch
    # cannot opt a descriptor into this implementation.
    unauth,_=fixture('source-cross-merge',dma_target);d.bind_accessor(unauth,stack_pointer=SP,library=library)
    try:unauth.dispatch(d.ENTRY,(OBJECT,0,LENGTH,0x2000),B+0x865DE48,'descriptor_getPhysicalSegment')
    except NeedInput as exc:assert exc.detail['kind']=='descriptor_target_authentication'
    else:raise AssertionError('routing requires actual authenticated method target')
    report=dict(status='PASS',target_words=184,cases=rows,
        exact_authenticated_accessor_routing=True,unproven_direct_routing_rejected=True,
        DMA_results_supplied=False,AVD_RAM_and_PAC_inputs_independent=True,
        selector_or_MMIO_completed=False,live_AVD_descriptor_class_bound=False,
        next='options0 enters the authenticated descriptor DMA-operation target with selector 0x1000001 and SP+8 state/size0x80; implementation required')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',target_words=184,cases=[dict(name=r['name'],words=r['original_instructions'],pc=r['pc'])for r in rows])))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    check(**vars(parser.parse_args()))
