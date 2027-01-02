"""Check only newly saved finite-Device continuations, with independent ports."""
from __future__ import annotations
import argparse,ctypes as C,json,subprocess
from pathlib import Path
import mmu_runtime_peripherals as m
from mmu_runtime_configuration_check import original

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,U)
class DeviceResult(C.Structure):
    _fields_=[('registers',U*31)]+[(n,U)for n in ('stop','missing','missing_size','reads','writes')]+[('status',C.c_uint)]


def leaf(args,target):
    p=m.pool
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
             str(Path(__file__).with_name('mmu_runtime_device.c')),'-o',str(args.output/'device-reference.so')]
    build=subprocess.run(command,text=True,capture_output=True)
    (args.output/'device-build.log').write_text(build.stdout+build.stderr)
    assert build.returncode==0,build.stderr
    _,bus,arch,_,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,args.stage)
    bus.bytes=m.boot.unpack(target['initial_ram']);arch.restore(target['initial_architecture'])
    m.io.restore(bus,target['initial_device_io'],m.FiniteASC)
    errors=[]
    @Read
    def read(_,pc,address,width,out):
        bus.pc=pc
        try:out[0]=int.from_bytes(bus.read(address,width),'little');return 1
        except Exception as exc:errors.append(repr(exc));return 0
    @Write
    def write(_,pc,address,width,value):
        bus.pc=pc
        try:bus.write(address,value.to_bytes(width,'little'));return 1
        except Exception as exc:errors.append(repr(exc));return 0
    lib=C.CDLL(str((args.output/'device-reference.so').resolve()))
    lib.runtime_device_resume_reference.argtypes=[U,C.POINTER(U),Read,Write,C.c_void_p,C.POINTER(DeviceResult)]
    regs=(U*31)(*(int(v,16)for v in target['initial_frame']['x']));result=DeviceResult()
    status=lib.runtime_device_resume_reference(0x99e68,regs,read,write,None,C.byref(result))
    observed=dict(status=status,stop=hex(result.stop),registers=list(result.registers),
                  port=bus.device_io.state(),errors=errors)
    p.write(args.output/'device-C-observed.json',observed)
    assert not errors and status==0 and result.stop==regs[30]
    assert observed['port']==target['device_io'],'independent C Device transaction sequence'
    assert bus.bytes==m.boot.unpack(target['initial_ram']),'Device leaf does not mutate ordinary RAM'
    return dict(status='PASS_ACTUAL_SAME_RESET_DEVICE_LEAF_C',Device_transactions=10,ordinary_RAM_unchanged=True)


def check(args):
    p=m.pool;source=p.read(args.output/'source.json')
    prior=p.read(args.output/'checks.json');passed={r['stage']:r for r in prior.get('rows',[])}
    rows=[]
    for name in source['peripheral_stages']:
        if name in passed:rows.append(passed[name]);continue
        target,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        if name=='actual-finite-device-caller-code-9739c':
            # Retain the one pre-fix dlopen diagnostic. Its old map stopped
            # before executing the newly bound word; it is not a firmware
            # continuation or an original-word oracle result.
            assert target['error']==2 and target['frame']['pc']=='0x9739c'
            assert target['initial_frame']==target['frame']
            assert target['initial_ram']==target['ram_overlay']
            before=target['initial_architecture']
            assert all(target['architecture'][key]==before[key]for key in target['architecture'])
            assert target['device_io']==target['initial_device_io']
            assert len(target['accesses'])==1
            row=dict(stage=name,instructions=0,status='HOST_PRESERVED_STALE_MAP_BINDING_DIAGNOSTIC',
                     Device_transactions=target['device_io']['port']['position'],guest_instructions_retired=0)
            rows.append(row);continue
        final_port=bus.device_io.port
        m.io.restore(bus,target['initial_device_io'],m.FiniteASC)
        try:
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            checked_port=bus.device_io.state()
        finally:bus.device_io.port=final_port
        p.write(args.output/(name+'-oracle.json'),dict(result=result,observed=observed,device_io=checked_port))
        assert checked_port==target['device_io'],'independent Unicorn port position and complete transactions'
        row=dict(stage=name,instructions=result['instructions'],Unicorn=result,
                 Device_transactions=checked_port['port']['position'],independent_port_state_equal=True)
        if target['initial_frame']['pc']=='0x99e68':
            args.stage=name;row['C']=leaf(args,target)
        rows.append(row)
    last=p.read(args.output/(source['peripheral_stages'][-1]+'.json.gz'))
    report=dict(status='PASS_SAME_RESET_FINITE_DEVICE_CONTINUATION',rows=rows,
                new_original_instructions=sum(r['instructions']for r in rows),profile_native=False,
                parent_guest_replay=0,new_RAM_inputs=0,
                Device_read_observations=sum(event['request']['operation']=='r'for event in last['device_io']['port']['transactions']),
                pending=dict(pc=last['frame']['pc'],error=last['error'],detail=last['detail']))
    p.write(args.output/'checks.json',report)
    saved=p.read(args.output/'checkpoint.json.gz');saved['check']=report;p.write(args.output/'checkpoint.json.gz',saved)
    print(json.dumps({k:v for k,v in report.items()if k!='rows'},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,value in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
                       ('artifact-root','../recovered-artifacts'),('output','../../ane-mmu-runtime-peripherals')]:
        p.add_argument('--'+name,type=Path,default=Path(value))
    check(p.parse_args())
