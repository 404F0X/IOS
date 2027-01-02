"""Resume the checked partial Device leaf, preserving its completed writes."""
from __future__ import annotations
import argparse,ctypes as C,json,subprocess
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
import mmu_runtime_device_check as prior


def check(args):
    p=prior.m.pool;args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'checks.json').exists(),'passed resume chain must not replay'
    inputs=p.read(args.parent/'experiment.json')
    old=next(row for row in p.read(args.parent/'original-targets.json')if row['name']=='finite_reads_exhausted_after_three_writes')
    old_c=p.read(args.parent/'C-finite_reads_exhausted_after_three_writes.json')
    assert old['pc']==old_c['result']['stop']==0x99ea8
    stages=[dict(name='continue_to_missing_final_write',reads=[0x12345678,0xa0000002],accept_write=False),
            dict(name='resume_final_write_and_return',reads=[],accept_write=True)]
    p.write(args.output/'experiment.json',dict(
        hypothesis='saved GPRs and RAM resume the remaining RMW instructions without reissuing the first three writes',
        prefix_original=str(args.parent/'original-targets.json'),prefix_C=str(args.parent/'C-finite_reads_exhausted_after_three_writes.json'),
        prefix_guest_replay=0,parent_runtime_guest_instructions=0,native_observation=False,stages=stages,
        explicit_external_inputs='two finite read32 observations and later acceptance of the final write'))
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(__file__).with_name('mmu_runtime_device.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    lib.runtime_device_resume_reference.argtypes=[prior.U,C.POINTER(prior.U),prior.READ,prior.WRITE,C.c_void_p,C.POINTER(prior.Result)]
    target=dict(pc=old['pc'],registers=old['registers'],object_RAM=old['object_RAM'],device_shadow=old['device_shadow'])
    reference=dict(pc=old_c['result']['stop'],registers=old_c['registers'],object_RAM=old['initial_object'],device_shadow=old_c['device_shadow'])
    rows=[]
    for stage in stages:
        uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        for base in(0x99000,0x50b000,prior.BASE):uc.mem_map(base,0x1000)
        uc.mem_write(0x99e68,b''.join(bytes.fromhex(row[1])for row in inputs['words']))
        uc.mem_write(0x50b000,bytes.fromhex(target['object_RAM']));uc.mem_write(prior.BASE,bytes.fromhex(target['device_shadow']))
        for reg,value in zip(prior.GPRS,target['registers'],strict=True):uc.reg_write(reg,value)
        uc.reg_write(A.UC_ARM64_REG_SP,old['SP']);uc.reg_write(A.UC_ARM64_REG_NZCV,old['NZCV'])
        pc_start=target['pc'];index=0;pcs=[];events=[];failed={}
        def code(machine,pc,size,_):
            nonlocal index
            pcs.append(pc)
            if pc in prior.READ_SITES:
                assert index<len(stage['reads']),'undeclared new Device read'
                address=prior.BASE+prior.READ_SITES[pc]
                machine.mem_write(address,stage['reads'][index].to_bytes(4,'little'));index+=1
            if pc==0x99ecc and not stage['accept_write']:
                failed.update(pc=pc,address=prior.BASE+0x80c,width=4);machine.emu_stop()
        def read(machine,access,address,width,value,_):
            events.append(['r',machine.reg_read(A.UC_ARM64_REG_PC),address,width,int.from_bytes(machine.mem_read(address,width),'little')])
        def write(machine,access,address,width,value,_):events.append(['w',machine.reg_read(A.UC_ARM64_REG_PC),address,width,value])
        uc.hook_add(UC_HOOK_CODE,code);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
        uc.emu_start(pc_start,prior.RETURN,count=30)
        target=dict(pc=uc.reg_read(A.UC_ARM64_REG_PC),registers=[uc.reg_read(reg)for reg in prior.GPRS],
            object_RAM=bytes(uc.mem_read(0x50b000,0x1000)).hex(),device_shadow=bytes(uc.mem_read(prior.BASE,0x1000)).hex(),
            events=events,pcs=pcs,missing=failed)
        p.write(args.output/(stage['name']+'-original.json'),target)
        obj=bytearray.fromhex(reference['object_RAM']);device=bytearray.fromhex(reference['device_shadow']);actual=[];errors=[];used=0
        @prior.READ
        def c_read(_,pc,address,width,out):
            nonlocal used
            if prior.BASE<=address<prior.BASE+0x1000:
                if used==len(stage['reads']):return 0
                value=stage['reads'][used];used+=1;pos=address-prior.BASE
                device[pos:pos+width]=value.to_bytes(width,'little')
            elif 0x50b000<=address<address+width<=0x50c000:
                pos=address-0x50b000;value=int.from_bytes(obj[pos:pos+width],'little')
            else:errors.append(['read',pc,address,width]);return 0
            out[0]=value;actual.append(['r',pc,address,width,value]);return 1
        @prior.WRITE
        def c_write(_,pc,address,width,value):
            if pc==0x99ecc and not stage['accept_write']:return 0
            if not prior.BASE<=address<address+width<=prior.BASE+0x1000:
                errors.append(['write',pc,address,width]);return 0
            pos=address-prior.BASE;device[pos:pos+width]=value.to_bytes(width,'little')
            actual.append(['w',pc,address,width,value]);return 1
        result=prior.Result();registers=(prior.U*31)(*reference['registers'])
        status=lib.runtime_device_resume_reference(reference['pc'],registers,c_read,c_write,None,C.byref(result))
        reference=dict(pc=result.stop,registers=list(result.registers),object_RAM=obj.hex(),device_shadow=device.hex())
        p.write(args.output/(stage['name']+'-C.json'),dict(state=reference,status=status,events=actual,errors=errors,
            missing=dict(address=result.missing,width=result.missing_size)))
        assert not errors and actual==target['events'],'complete remaining access order'
        assert all(reference[key]==target[key]for key in reference),'all31 GPR and complete component RAM'
        assert used==index and uc.reg_read(A.UC_ARM64_REG_SP)==old['SP']and uc.reg_read(A.UC_ARM64_REG_NZCV)==old['NZCV']
        if failed:assert status==2 and(result.missing,result.missing_size)==(failed['address'],failed['width'])
        else:assert status==0 and not result.missing and not result.missing_size
        rows.append(dict(stage=stage['name'],start=hex(pc_start),stop=hex(target['pc']),
            retired_original_instructions=len(pcs)-bool(failed),Device_reads=index,
            Device_writes=sum(row[0]=='w'for row in actual),status=status,all31_GPR_and_RAM_equal=True))
    report=dict(status='PASS_DEVICE_FAULT_CONTINUATION',stages=rows,
        prefix_guest_replay=0,parent_runtime_guest_instructions=0,repeated_committed_writes=0,
        native_checkpoint_modified=False,native_observation=False)
    p.write(args.output/'checks.json',report);print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=Path('../../ane-mmu-runtime-device'))
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-device-resume'))
    check(p.parse_args())
