"""Only new explicit mapper-policy producers and their permitted DMA suffix."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,
    UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED)
from unicorn import arm64_const as A
from accessor import NeedInput
import mapper_policy as p
import general_descriptor_dma as dma
from mapper_policy_build import build
from general_descriptor_check import Architecture as PriorArchitecture,snapshot,save,KEYS,STACK as OLD_STACK,STACK_SIZE as OLD_STACK_SIZE
from sptm.owner_pac import authenticate48

B=0xFFFFFE0000000000


class Architecture(PriorArchitecture):
    def operation(self,pc,word,pointer,modifier):
        expected,operation=self.words[pc];assert expected==word
        if operation=='mrs':
            if self.state.tpidr_el1 is None:raise KeyError(('NEED_EXPLICIT_AVD_TPIDR_EL1',hex(pc)))
            return self.state.tpidr_el1
        if operation=='autibsp':
            lo,hi=KEYS['IB']
            value,matched=authenticate48(pointer,modifier,lo,hi,algorithm='qarma5',version='base')
            if not matched:raise KeyError('AVD policy LAB return authentication failed')
            self.events.append(dict(pc=hex(pc),operation=operation,key='IB',software_LAB=True,hardware_binding=False))
            return value
        return super().operation(pc,word,pointer,modifier)


def is_stack(a):
    return p.STACK<=a<p.STACK+p.STACK_SIZE or OLD_STACK<=a<OLD_STACK+OLD_STACK_SIZE


def nonstack(state):return {a:v for a,v in state.memory.items()if not is_stack(a)}


def ordered(state):
    return [(r['op'],r['pc'],r['address']+n,v)for r in state.trace if r['op']in ('load','store')
        for n,v in enumerate(r['value'].to_bytes(r['width'],'little'))if not is_stack(r['address']+n)]


def original(source,artifacts,property_result,table,code,sites,stages,expected_state):
    saved,state,abi,paused,policy,bus=p.prepare(source,artifacts,property_result,table)
    arch=Architecture(state,sites)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages=set()
    def admit(a,n=1):
        for page in range(a&~0xfff,((a+n-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    for pc,word in code.items():admit(pc,4);uc.mem_write(pc,word)
    for page in {a&~0xfff for a in expected_state.memory}:admit(page)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    stop,count=0,0
    def instruction(machine,pc,width,user):
        nonlocal count
        if pc==stop:machine.emu_stop();return
        count+=1
        if pc not in sites:return
        word,op=sites[pc]
        if op in ('pacibsp','retab','autibsp'):pointer,modifier=machine.reg_read(regs[30]),machine.reg_read(A.UC_ARM64_REG_SP)
        elif op=='autda':pointer,modifier=machine.reg_read(regs[word&31]),machine.reg_read(regs[word>>5&31])
        elif op=='mrs':pointer=modifier=0
        else:pointer,modifier=machine.reg_read(regs[word>>5&31]),machine.reg_read(regs[word&31])
        value=arch.operation(pc,word,pointer,modifier)
        if op in ('pacibsp','autibsp'):
            machine.reg_write(regs[30],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        elif op in ('autda','mrs'):
            machine.reg_write(regs[word&31],value);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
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
    counts=[]
    for stage in stages:
        initial,target=stage['initial_frame'],stage['final_frame']
        stop,before=int(target['pc'],16),count;admit(stop,4)
        for reg,value in zip(regs,initial['x']):uc.reg_write(reg,int(value,16))
        uc.reg_write(A.UC_ARM64_REG_SP,int(initial['sp'],16));uc.reg_write(A.UC_ARM64_REG_PSTATE,int(initial['nzcv'],16)<<28|4)
        for n in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(initial['q'])[n*16:n*16+16],'little'))
        uc.emu_start(int(initial['pc'],16),stop+4,count=100000)
        assert [hex(uc.reg_read(r))for r in regs]==target['x'],(stage['name'],'GPR')
        assert hex(uc.reg_read(A.UC_ARM64_REG_PC))==target['pc']
        assert hex(uc.reg_read(A.UC_ARM64_REG_SP))==target['sp']
        assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==int(target['nzcv'],16)
        assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16,'little')for n in range(32)).hex()==target['q']
        counts.append(dict(name=stage['name'],original_instructions=count-before))
    assert state.memory==expected_state.memory,'original complete same-Bus RAM'
    assert ordered(state)==ordered(expected_state),'original ordered nonstack reads/writes'
    return counts


def check(q):
    root=Path(__file__).resolve().parents[2];artifacts=root.parent/'recovered-artifacts'
    output=q/'avd-mapper-policy';source=q/'avd-descriptor-dma/checkpoint.json.gz'
    build(artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho',artifacts,output)
    library=p.build_library(output/'mapper_policy.so')
    map_dirs=[output/'map',q/'avd-descriptor-dma/map',q/'avd-descriptor/map']
    code={};sites={}
    for directory in map_dirs:
        receipt=json.loads((directory/'source-receipt.json').read_text())
        for function in receipt['functions']:
            for address,word,mnemonic,operands in function['words']:
                pc=int(address,16);data=bytes.fromhex(word);code[pc]=data
                if mnemonic in ('pacibsp','retab','autibsp','autda','blraa','mrs'):
                    sites[pc]=(int.from_bytes(data,'little'),mnemonic)
    table=dma.table_from_map(q/'avd-descriptor-dma/map');rows=[]
    for name,property_result in (('required',0x260000),('not-required',0)):
        saved,state,abi,paused,policy,bus=p.prepare(source,artifacts,property_result,table)
        old_dma=bytes(paused);stages=[];arch=Architecture(state,sites)
        initial=snapshot(policy)
        visits=dma.run_maps(bus,arch,policy,abi,[output/'map'],p.AFTER_POLICY)
        stages.append(dict(name='real property-result CMP/CSET/BL and policy',initial_frame=initial,
            final_frame=snapshot(policy),visits=visits))
        assert bytes(paused)==old_dma,'paused DMA Frame changed during publisher'
        if property_result:
            assert not policy.error and policy.pc==p.AFTER_POLICY
            assert bytes(state.memory[p.SYSTEM+n]for n in range(8))==bytes.fromhex('0200000000000000')
            initial=snapshot(paused)
            visits=dma.run_maps(bus,arch,paused,abi,map_dirs,0x7FFF5000)
            stages.append(dict(name='retained DMA suffix after real sentinel store',initial_frame=initial,
                final_frame=snapshot(paused),visits=visits))
            assert paused.pc==B+0x8663260 and paused.error==1 and bus.failed_beat==(0x200090,8)
            active=paused
        else:
            assert policy.pc==B+0x8658984 and policy.error==1 and bus.failed_beat==(p.LOCK,8)
            assert p.SYSTEM not in state.memory and not bus.admissions
            active=policy
        counts=original(source,artifacts,property_result,table,code,sites,stages,state)
        _,readable,_,readable_dma,_,_=p.prepare(source,artifacts,property_result,table)
        result=p.readable(readable,property_result,readable_dma,library=library)
        assert nonstack(readable)==nonstack(state),'readable C nonstack RAM'
        assert ordered(readable)==ordered(state),'readable C ordered nonstack reads/writes'
        expected_pc=B+0x8663260 if property_result else B+0x8658984
        expected_address=0x200090 if property_result else p.LOCK
        assert result['required']==dict(kind='memory',address=expected_address,width=8,pc=expected_pc,first_missing=expected_address)
        destination=output/name;destination.mkdir(exist_ok=True)
        save(destination/'checkpoint.json.gz',snapshot(active),state,dict(source_checkpoint=str(source),
            LAB=saved['LAB'],architecture_events=arch.events,stages=stages,
            paused_DMA_frame=snapshot(paused),policy_frame=snapshot(policy),
            explicit_property_result=hex(property_result),native_policy='unknown',
            policy_completed=bool(property_result),DMA_resumed=bool(property_result)))
        save(destination/'readable-state.json.gz',None,readable,dict(result=result))
        rows.append(dict(name=name,explicit_property_result=hex(property_result),stages=counts,
            gSystem=None if not property_result else 2,policy_completed=bool(property_result),
            DMA_resumed=bool(property_result),first_required=result['required'],
            actual_store_admissions=bus.admissions,original_full_Frames_and_RAM_equal=True,
            readable_C_nonstack_RAM_and_ordered_reads_writes_equal=True))
    report=dict(status='PASS',new_target_words=47,policies=rows,native_T8132_policy='unknown',
        actual_native_condition='IOPlatformExpert::start getProperty(IOPlatformMapperPresent) != NULL after boot-argument removal',
        policy_entry=hex(p.SET_REQUIRED),caller=hex(p.CALLER),IOMapper_start_entry=hex(B+0x86580D0),
        IOMapper_start_store=hex(B+0x865818C),required_policy_sentinel_is_live_mapper=False,
        old_five_cases_or_36_instruction_input_reexecuted=False,
        selector_and_MMIO_completed=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',new_words=47,policies=[dict(name=r['name'],stages=r['stages'],
        gSystem=r['gSystem'],required_pc=hex(r['first_required']['pc']),required_address=hex(r['first_required']['address']))for r in rows],
        native_policy='unknown')))


if __name__=='__main__':
    p_=argparse.ArgumentParser(description=__doc__);p_.add_argument('--q',type=Path,required=True)
    check(**vars(p_.parse_args()))
