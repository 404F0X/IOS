"""Guard the real timer-control MRS against reuse of its earlier write value."""
from __future__ import annotations
import argparse,json
from pathlib import Path
import mmu_runtime_peripherals as m


def check(args):
    p=m.pool;args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'checks.json').exists(),'consume the passed guard result'
    p.write(args.output/'experiment.json',dict(
        hypothesis='the generic last-write bank cannot provide the timer control MRS read value, including independently changing ISTATUS',
        expected='the actual bound94544 MRS remains a strict architecture dependency despite an earlier CNTP_CTL=0 write',
        source=str(args.parent/'checkpoint.json.gz'),parent_guest_replay=0,guest_instructions=0))
    saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x97acc,1,0x2e0001018)
    site=arch.sites[0x94544];assert site[1:] == ('mrs','x8, cntp_ctl_el0')
    before=arch.state();port=bus.device_io.state();accesses=list(bus.accesses)
    assert before['values']['cntp_ctl_el0']==0
    legacy=m.prior.Architecture.operation(arch,0x94544,site[0],0,0)
    arch.restore(before)
    failure=None
    try:arch.operation(0x94544,site[0],0,0)
    except KeyError as exc:failure=str(exc)
    p.write(args.output/'observed.json',dict(site=[hex(site[0]),*site[1:]],
        prior_last_write_read_value=legacy,strict_failure=failure,architecture=arch.state()))
    assert legacy==0 and failure is not None
    assert arch.state()==before and bus.device_io.state()==port and bus.accesses==accesses
    report=dict(status='PASS_CNTP_CONTROL_WRITE_IS_NOT_READBACK',PC='0x94544',
        register='cntp_ctl_el0',prior_written_value=0,read_value_known=False,
        complete_architecture_unchanged=True,Device_state_unchanged=True,
        guest_memory_accesses=0,guest_instructions=0,parent_guest_replay=0)
    p.write(args.output/'checks.json',report);print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,value in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
                       ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-peripherals'),
                       ('output','../../ane-mmu-runtime-timer-read-guard')]:
        p.add_argument('--'+name,type=Path,default=Path(value))
    check(p.parse_args())
