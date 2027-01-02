"""Only the newly implemented DMA continuation of the retained default case."""
import argparse
import ctypes as C
import json
from pathlib import Path
from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,
    UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED)
from unicorn import arm64_const as A
from accessor import NeedInput
import general_descriptor_dma as d
from general_descriptor_dma_build import build,B
# Reuse only this checkpoint's original AVD LAB architecture/profile and
# serializers. No old fixture or old check function is invoked.
from general_descriptor_check import Architecture,snapshot,save,KEYS,STACK,STACK_SIZE


def nonstack(state):return {a:v for a,v in state.memory.items()if not STACK<=a<STACK+STACK_SIZE}


def ordered(state,buffer):
    return [(r['op'],r['pc'],r['address']+n,v)for r in state.trace if r['op']in ('load','store')
        for n,v in enumerate(r['value'].to_bytes(r['width'],'little'))
        if not STACK<=r['address']+n<STACK+STACK_SIZE or buffer<=r['address']+n<buffer+0x80]


def original(source,artifacts,table,code,sites,expected,target_state):
    saved,state,abi,frame=d.restore_checkpoint(source,artifacts)
    bus=d.Bus(state,table);arch=Architecture(state,sites)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages=set()
    def admit(a,n=1):
        for page in range(a&~0xfff,((a+n-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in code.items():admit(pc,4);uc.mem_write(pc,word)
    for page in {a&~0xfff for a in state.memory}:admit(page)
    stop=int(expected['pc'],16);count=0
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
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
    for reg,value in zip(regs,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q)[n*16:n*16+16],'little'))
    uc.emu_start(frame.pc,stop+4,count=100000)
    assert [hex(uc.reg_read(r))for r in regs]==expected['x'],'original GPR'
    assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==expected['pc']
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==expected['sp']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(expected['nzcv'],16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==expected['q']
    assert state.memory==target_state.memory,'original complete retained RAM'
    assert ordered(state,frame.x[2])==ordered(target_state,frame.x[2]),'original ordered memory and DMA-state accesses'
    bus.pc=stop
    try:bus.read(d.SYSTEM,8)
    except KeyError:pass
    else:raise AssertionError('unknown runtime gSystem must remain absent')
    return count


def check(q):
    root=Path(__file__).resolve().parents[2];artifacts=root.parent/'recovered-artifacts'
    output=q/'avd-descriptor-dma';source=q/'avd-descriptor/default-DMA/machine-checkpoint.json.gz'
    build(artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho',artifacts,output)
    library=d.build_library(output/'general_descriptor_dma.so')
    map_dirs=[output/'map',q/'avd-descriptor/map']
    code={};sites={}
    for directory in map_dirs:
        receipt=json.loads((directory/'source-receipt.json').read_text())
        for function in receipt['functions']:
            for address,word,mnemonic,operands in function['words']:
                pc=int(address,16);data=bytes.fromhex(word)
                code[pc]=data
                if mnemonic in ('pacibsp','retab','autda','blraa'):
                    sites[pc]=(int.from_bytes(data,'little'),mnemonic)
    saved,state,abi,frame=d.restore_checkpoint(source,artifacts)
    initial=snapshot(frame);args=tuple(frame.x[:4]);buffer=args[2]
    assert args==(0x200000,0x1000001,0x603E28,0x80)
    assert d.SYSTEM not in state.memory
    table=d.table_from_map(output/'map');bus=d.Bus(state,table);arch=Architecture(state,sites)
    return_pc=int(saved['initial_frame']['x'][30],16)
    visits=d.run_maps(bus,arch,frame,abi,map_dirs,return_pc)
    assert frame.pc==B+0x8663254 and frame.error==1
    assert bus.failed_beat==(d.SYSTEM,8)
    final=snapshot(frame)
    count=original(source,artifacts,table,code,sites,final,state)
    _,readable,_,readable_frame=d.restore_checkpoint(source,artifacts)
    try:d.first_segment(readable,*args,library=library,map_directory=output/'map')
    except NeedInput as exc:required=exc.detail
    else:raise AssertionError('DMA must stop at actual absent mapper publication')
    assert required==dict(kind='memory',address=d.SYSTEM,width=8,pc=B+0x8663254,first_missing=d.SYSTEM)
    assert nonstack(readable)==nonstack(state),'readable C nonstack RAM'
    assert ordered(readable,buffer)==ordered(state,buffer),'readable C ordered memory and DMA state'
    original_state={int(r['address'],16)+n:v for r in saved['memory']for n,v in enumerate(bytes.fromhex(r['data_hex']))}
    assert all(state.memory[buffer+n]==original_state[buffer+n]for n in range(0x80))
    assert not any(r['op']=='store'and buffer<=r['address']<buffer+0x80 for r in state.trace)
    save(output/'checkpoint.json.gz',final,state,dict(source_checkpoint=str(source),initial_frame=initial,
        LAB=saved['LAB'],architecture_events=arch.events,first_required=required,
        retained_parent_method_frame=True,old_method_entry_reexecuted=False))
    save(output/'readable-state.json.gz',None,readable,dict(first_required=required))
    report=dict(status='PASS',new_target_words=549,new_original_instructions=count,
        entry=hex(d.ENTRY),stop=hex(frame.pc),first_required=required,visits=visits,
        original_full_Frame_and_retained_RAM_equal=True,
        readable_C_nonstack_RAM_and_ordered_DMA_state_reads_equal=True,
        DMA_state_output_unmodified=True,retained_default_case_Bus_Frame_and_PAC=True,
        cached_gIOSystemMapper=dict(address=hex(B+0xABF7E98),retained_value=0),
        required_IOMapper_gSystem=dict(address=hex(d.SYSTEM),value='absent',
            source='IOMapper.cpp:63,119,142..152; requires start(provider) or setMapperRequired(hasMapper) lifecycle'),
        physical_range_walk_implemented_in_readable_C=True,
        physical_range_walk_executed=False,selector_and_MMIO_completed=False,
        old_five_cases_reexecuted=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',new_words=549,new_original_instructions=count,
        stop=hex(frame.pc),required_address=hex(d.SYSTEM),DMA_output_produced=False)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    check(**vars(p.parse_args()))
