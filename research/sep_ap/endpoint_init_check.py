"""New superclass/typed allocation continuations; no old SEP paths rerun."""
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess
from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,
                     UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED)
from unicorn import arm64_const as A
import endpoint_init as r
import endpoint_registry as prior
import send as common
from endpoint_registry_check import STACK,SP,RETURN,OBJECT,ordered,persistent,all_ordered_bytes


def original(initial_state,initial_frame,source,abi,expected,expected_state):
    state=copy.deepcopy(initial_state);frame=abi.Frame.from_buffer_copy(bytes(initial_frame))
    bus=common.Bus(state);arch=r.Architecture(source)
    code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);pages=set()
    def admit(address,width=1):
        for page in range(address&~0xfff,((address+width-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,data in code.items():admit(pc,4);uc.mem_write(pc,data)
    for address in state.memory:admit(address)
    for address in source['fixups']:admit(int(address,16),8)
    admit(int(expected['pc'],16),4)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    count=0;fault=None;before=None;rollback=False
    def instruction(machine,pc,width,user):
        nonlocal count,fault,before
        if pc==RETURN:machine.emu_stop();return
        if pc not in code:fault=(2,pc);machine.emu_stop();return
        count+=1
        before=([machine.reg_read(x)for x in regs],machine.reg_read(A.UC_ARM64_REG_SP),
                machine.reg_read(A.UC_ARM64_REG_PSTATE),pc)
        if pc not in arch.sites:return
        word,operation=arch.sites[pc]
        if operation in('pacibsp','retab','autibsp'):
            pointer,modifier=machine.reg_read(regs[30]),machine.reg_read(A.UC_ARM64_REG_SP)
        elif operation=='mrs':pointer=modifier=0
        elif operation=='blraa':pointer,modifier=machine.reg_read(regs[word>>5&31]),machine.reg_read(regs[word&31])
        else:pointer,modifier=machine.reg_read(regs[word&31]),machine.reg_read(regs[word>>5&31])
        try:value=arch.operation(pc,word,pointer,modifier)
        except KeyError:fault=(3,word);machine.emu_stop();return
        if operation in('retab','blraa'):
            if operation=='blraa':machine.reg_write(regs[30],pc+4)
            machine.reg_write(A.UC_ARM64_REG_PC,value)
        else:
            dst=regs[30]if operation in('pacibsp','autibsp')else regs[word&31]
            machine.reg_write(dst,value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(machine,kind,address,width,value,user):
        nonlocal fault,rollback
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        try:data=bus.read(address,width)
        except KeyError:
            fault=(1,bus.failed_beat[0]);rollback=True;machine.emu_stop();return
        admit(address,width);machine.mem_write(address,data)
    def write(machine,kind,address,width,value,user):
        nonlocal fault,rollback
        bus.pc=machine.reg_read(A.UC_ARM64_REG_PC)
        try:bus.write(address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
        except KeyError:fault=(1,bus.failed_beat[0]);rollback=True;machine.emu_stop()
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda m,k,a,n,v,u:(admit(a,n)or True))
    for reg,value in zip(regs,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
    uc.emu_start(frame.pc,0,count=10000)
    if rollback:
        values,sp,nzcv,pc=before
        for register,value in zip(regs,values):uc.reg_write(register,value)
        uc.reg_write(A.UC_ARM64_REG_SP,sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,nzcv);uc.reg_write(A.UC_ARM64_REG_PC,pc)
    assert list(map(hex,(uc.reg_read(x)for x in regs)))==expected['x'],'original complete GPR'
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==expected['sp']
    assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==expected['pc']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(expected['nzcv'],16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==expected['q']
    assert fault==(expected['error'],int(expected['detail'],16))
    assert state.memory==expected_state.memory
    assert state.undefined_object_bytes==expected_state.undefined_object_bytes
    assert all_ordered_bytes(state)==all_ordered_bytes(expected_state)
    return count


def check(q,kernel,artifacts):
    output=q/'sep-endpoint-init';old=q/'sep-endpoint-registry'
    source=r.build(kernel,artifacts,old,output)
    library=output/'endpoint_init.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(library),
                    str(Path(r.__file__).with_suffix('.c'))],check=True)
    rows=[]
    for name,old_name,mode in[
        ('superclass-ioeventsource','true-init-superclass-boundary','superclass'),
        ('nub-typed-allocation','activate-7-typed-allocation-boundary','typed')]:
        checkpoint=old/old_name/'checkpoint.json.gz'
        saved,state,abi,frame,arch=r.prepare(checkpoint,source,artifacts,object_read_contract=mode=='superclass')
        assert frame.pc==(r.SUPER if mode=='superclass'else r.B+0x8581240)
        before=abi.Frame.from_buffer_copy(bytes(frame));initial_state=copy.deepcopy(state)
        assert common.snapshot(frame)==saved['frame'],'entry Frame must remain exact'
        initial=common.snapshot(frame);args=list(frame.x[:6])
        bus=common.Bus(state);machine=abi.Native(bus,arch,frame,output/'map/map.so');machine.run(RETURN)
        need=prior.required(frame,bus,arch,RETURN)
        count=original(initial_state,before,source,abi,common.snapshot(frame),state)
        other=copy.deepcopy(initial_state)
        result=r.readable(other,source,args,mode=mode,library=library,
                          architecture_samples=saved['architecture_samples'],
                          architecture_sample_index=saved['architecture_sample_index'])
        assert result['required']==need,(name,result,need)
        assert persistent(other)==persistent(state)and ordered(other)==ordered(state)
        assert other.undefined_object_bytes==state.undefined_object_bytes
        assert not result['result']['completed']
        assert not any(prior.TABLE<=a<prior.TABLE+256 for a in state.memory)
        if mode=='superclass':
            assert frame.pc==r.B+0x8649098 and need['address']==OBJECT+0x2a
            assert int.from_bytes(bytes(state.memory[OBJECT+0x18+n]for n in range(8)),'little')==args[1]
            assert [t['pc']for t in state.trace if t['op']=='store'and not STACK<=t['address']<STACK+0x8000]==[r.B+0x864915c]
        else:
            assert frame.pc==r.B+0x802711c and need['address']==r.VIEW
            assert not any(t['op']=='store'and not STACK<=t['address']<STACK+0x8000 for t in state.trace)
        destination=output/name;destination.mkdir(exist_ok=True)
        relative=Path('../../sep-endpoint-registry')/old_name/'checkpoint.json.gz'
        r.save(destination/'checkpoint.json.gz',frame,state,arch,dict(
            initial_frame=initial,source='../source.json',parent_checkpoint=str(relative),required=need,
            continuation_mode=mode,entry_Frame_RAM_bytes_preserved=True,
            object_storage_contract='only source explicit object fields and successful target writes readable; A5 storage is not a live field'if mode=='superclass'else None,
            typed_allocation_result_supplied=False))
        row=dict(name=name,new_original_instructions=count,pc=hex(frame.pc),required=need,
            original_complete_Frame_RAM_ordered_bytes_equal=True,
            readable_C_persistent_RAM_ordered_bytes_equal=True,
            inherited_target_words_executed=False,global_endpoint_table_published=False)
        rows.append(row)
        print(json.dumps(row),flush=True)
    report=dict(status='PASS',new_target_words=source['new_word_count'],inherited_target_words=source['inherited_word_count'],
        new_original_instructions=sum(row['new_original_instructions']for row in rows),paths=rows,
        hardware_operations=0,allocator_success_or_cross_Bus_state_supplied=False,old_SEP_cases_run=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k!='paths'}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in('q','kernel','artifacts'):parser.add_argument('--'+key,type=Path,required=True)
    check(**vars(parser.parse_args()))
