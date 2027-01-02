"""One new char-key query input; retain the existing DMA and policy boundaries."""
import argparse
import ctypes as C
import json
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn import arm64_const as A
import mapper_platform as p
from mapper_platform_build import build
from general_descriptor_dma import run_maps
from general_descriptor_check import Architecture as PriorArchitecture,snapshot,save,STACK as DMA_STACK,STACK_SIZE as DMA_STACK_SIZE


class Architecture(PriorArchitecture):
    def __init__(self,state,words):super().__init__(state,words);self.required=None
    def operation(self,pc,word,pointer,modifier):
        if self.words[pc][1]=='mrs':
            assert word==0xD538D088
            if self.state.tpidr_el1 is None:
                self.required=dict(kind='system_register',name='TPIDR_EL1',pc=pc,encoding=word)
                raise KeyError(self.required)
            return self.state.tpidr_el1
        return super().operation(pc,word,pointer,modifier)


def is_stack(address):
    return p.STACK<=address<p.STACK+p.STACK_SIZE or DMA_STACK<=address<DMA_STACK+DMA_STACK_SIZE


def nonstack(state):return {a:v for a,v in state.memory.items()if not is_stack(a)}


def ordered(state):
    return [(r['op'],r['pc'],r['address']+n,v)for r in state.trace if r['op']in ('load','store')
        for n,v in enumerate(r['value'].to_bytes(r['width'],'little'))if not is_stack(r['address']+n)]


def original(source,artifacts,kernel,platform_object,code,sites,expected,state_expected):
    _,state,_,paused,frame,bus=p.prepare(source,artifacts,kernel,platform_object)
    arch=Architecture(state,sites)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);pages=set()
    def admit(address,width=1):
        for page in range(address&~0xFFF,((address+width-1)&~0xFFF)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in code.items():admit(pc,4);uc.mem_write(pc,word)
    for page in {a&~0xFFF for a in state.memory}:admit(page)
    registers=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    count=0;stop=int(expected['pc'],16)
    def instruction(machine,pc,width,user):
        nonlocal count
        if pc==stop:machine.emu_stop();return
        count+=1
        if pc not in sites:return
        word,op=sites[pc]
        if op in ('pacibsp','retab'):pointer,modifier=machine.reg_read(registers[30]),machine.reg_read(A.UC_ARM64_REG_SP)
        else:raise AssertionError(('unbound original architecture operation',hex(pc),op))
        value=arch.operation(pc,word,pointer,modifier)
        if op=='pacibsp':machine.reg_write(registers[30],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        else:machine.reg_write(A.UC_ARM64_REG_PC,value)
    def read(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC);data=bus.read(address,width)
        admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,u:(admit(a,n)or True))
    for reg,value in zip(registers,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
    uc.emu_start(frame.pc,stop+4,count=100000)
    assert [hex(uc.reg_read(r))for r in registers]==expected['x'],'original GPR'
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==expected['sp']
    assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==expected['pc']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(expected['nzcv'],16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==expected['q'],'original SIMD'
    assert state.memory==state_expected.memory,'original complete same-Bus RAM'
    assert ordered(state)==ordered(state_expected),'original ordered nonstack accesses'
    return count


def check(q):
    root=Path(__file__).resolve().parents[2];artifacts=root.parent/'recovered-artifacts'
    source=q/'avd-descriptor-dma/checkpoint.json.gz';output=q/'avd-mapper-platform'
    kernel=artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho'
    build(kernel,artifacts,output/'source.json',output/'map')
    library=p.build_library(output/'mapper_platform.so')
    receipt=json.loads((output/'map/source-receipt.json').read_text());code={};sites={}
    for function in receipt['functions']:
        for address,word,mnemonic,operands in function['words']:
            pc=int(address,16);data=bytes.fromhex(word);code[pc]=data
            if mnemonic in ('pacibsp','retab','autda','blraa','mrs'):
                sites[pc]=(int.from_bytes(data,'little'),mnemonic)
    platform_object=0x270000
    saved,state,abi,paused,frame,bus=p.prepare(source,artifacts,kernel,platform_object)
    original_dma=bytes(paused);initial=snapshot(frame);arch=Architecture(state,sites)
    visits=run_maps(bus,arch,frame,abi,[output/'map'],p.RETURN)
    assert frame.pc==p.B+0x85C08EC and frame.error==3
    assert arch.required==dict(kind='system_register',name='TPIDR_EL1',pc=frame.pc,encoding=0xD538D088)
    assert bytes(paused)==original_dma
    assert p.B+0xAB3F2C0 not in state.memory and platform_object not in state.memory and p.POOL not in state.memory
    expected=snapshot(frame)
    count=original(source,artifacts,kernel,platform_object,code,sites,expected,state)
    _,readable_state,_,readable_paused,_,readable_bus=p.prepare(source,artifacts,kernel,platform_object)
    result=p.readable(readable_state,readable_bus.image,platform_object,library=library)
    assert result['required']==arch.required
    assert result['key_length']==23
    assert nonstack(readable_state)==nonstack(state)
    assert ordered(readable_state)==ordered(state),'readable C ordered nonstack accesses'
    save(output/'checkpoint.json.gz',expected,state,dict(source_checkpoint=str(source),LAB=saved['LAB'],
        paused_DMA_frame=snapshot(paused),initial_query_frame=initial,visits=visits,
        architecture_events=arch.events,required=arch.required,
        component_ABI=dict(entry=hex(p.ENTRY),X0=hex(platform_object),X1=hex(p.KEY),
            receiver='opaque incoming platform-instance identity; object fields not admitted or constructed',
            method_binding='AppleARMPE target vtable+0x118 -> 85fa78c; explicit method entry, not completed platform start'),
        native_policy='unknown',policy_publisher_executed=False,DMA_resumed=False))
    save(output/'readable-state.json.gz',None,readable_state,dict(result=result))
    report=dict(status='PASS',map_words=receipt['new_instructions'],new_original_instructions=count,
        original_full_Frame_RAM_equal=True,readable_C_nonstack_RAM_and_ordered_accesses_equal=True,
        paused_DMA_unchanged=True,native_policy='unknown',gSystem_published=False,
        required=arch.required,intern_key_length=result['key_length'],
        next_real_chain='85c08ec MRS TPIDR_EL1 -> thread+1a8 preemption -> cpu+SMR domain ab3e188 -> pool abf7878 -> registry property lock/table',
        allocator_reimplemented=False,old_policy_cases_or_DMA36_prefix_executed=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    check(**vars(parser.parse_args()))
