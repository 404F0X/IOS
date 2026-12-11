"""Attempt only the pending original load through the installed Device router."""
from __future__ import annotations
import argparse,ctypes as C,json
from pathlib import Path
import mmu_runtime_configuration as m


def check(args):
    p=m.pool;args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'target.json.gz').exists(),'consume saved guard target'
    p.write(args.output/'experiment.json',dict(
        hypothesis='the actual Native read callback uses strict Device routing even with conflicting ordinary backing at its translated PA',
        expected='the original99e68 load fails before retirement and preserves the full retained Frame, architecture and RAM',
        source_checkpoint=str(args.parent/'checkpoint.json.gz'),
        explicit_host_test_backing=dict(PA='0x501600040',data='12345678',device_input=False),
        parent_guest_replay=0,new_Device_inputs=0,persisted_parent_modified=False))
    saved,bus,arch,frame,native=m.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x99e68,1,0x2e0000040)
    assert bus.code[frame.pc]==bytes.fromhex('0a4140b9')and bus.device_io.port is None
    pa=0x501600040;assert all(pa+j not in bus.bytes for j in range(4))
    for j,value in enumerate(bytes.fromhex('12345678')):bus.bytes[pa+j]=value
    frame_before=C.string_at(C.addressof(frame),C.sizeof(frame));ram_before=p.pack_overlay({},bus.bytes);arch_before=arch.state()
    bus.accesses=[];frame.error=frame.detail=0
    outcome=native.run(0x99db8)
    target=m.snapshot(bus,arch,frame,outcome=outcome,initial_ram=ram_before,
        initial_frame_bytes=frame_before.hex(),initial_architecture=arch_before,accesses=bus.accesses)
    p.write(args.output/'target.json.gz',target)
    assert C.string_at(C.addressof(frame),C.sizeof(frame))==frame_before,'complete800B retained Frame'
    assert target['ram_overlay']==ram_before and arch.state()==arch_before
    assert bus.device_io.state()==dict(version=1,port=None)
    assert bus.accesses[-1]==('fault',0x99e68,0x2e0000040,4)
    assert not any(row[0]=='w'for row in bus.accesses)
    report=dict(status='PASS_NATIVE_DEVICE_ROUTER_MISSING_INPUT_GUARD',
        pc='0x99e68',instruction='0xb940410a',error=frame.error,detail=hex(frame.detail),
        actual_original_instruction_attempts=1,retired_original_instructions=0,parent_guest_replay=0,
        Frame_bytes_unchanged=C.sizeof(frame),complete_RAM_equal=True,complete_architecture_equal=True,
        conflicting_ordinary_backing_ignored=True,new_Device_inputs=0,persisted_parent_modified=False)
    p.write(args.output/'checks.json',report);print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,value in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-configuration'),('output','../../ane-mmu-runtime-io-native')]:
        p.add_argument('--'+name,type=Path,default=Path(value))
    check(p.parse_args())
