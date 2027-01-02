"""Return the same reset's resumed System Thread to its actual7C34 caller."""
from __future__ import annotations
import argparse,json,shutil
from pathlib import Path
import mmu_runtime_worker_switch as prior

pool,snapshot=prior.pool,prior.snapshot
restore_checkpoint=prior.restore_checkpoint


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if args.oracle_only:
        from mmu_runtime_thread_check import original
        source=pool.read(args.output/'source.json');name='actual-System-Thread-return'
        cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=pool.read(cache)
        else:
            target=pool.read(args.output/(name+'.json.gz'))
            _,bus,arch,_,_=restore_checkpoint(args.payload,args.artifact_root,args.output,name)
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);pool.write(cache,oracle)
        report=pool.read(args.output/'checks.json')
        report.update(status='PASS_SAVED_SYSTEM_THREAD_RETURN_ORIGINAL',Unicorn=oracle,
            original_instructions=oracle['result']['instructions'])
        pool.write(args.output/'checks.json',report)
        saved=pool.read(args.output/'checkpoint.json.gz');saved['check']=report
        pool.write(args.output/'checkpoint.json.gz',saved)
        print(json.dumps(dict(status=report['status'],instructions=report['original_instructions'])))
        return
    assert not(args.output/'checkpoint.json.gz').exists(),'the real return target must not replay'
    assert pool.read(args.parent/'C/eret/checks.json')['status'].startswith('PASS')
    pool.write(args.output/'experiment.json',dict(
        hypothesis='the actual restored System Thread9B768 unwinds its own request/adopt stack and returns to the real7C34 instruction after BL7C30',
        expected='factory return with this Bus thread handle or a strict new input; nonzero state branch stays real',
        parent_guest_replay=0,new_RAM_inputs=0,new_register_values=0,new_counter_observations=0))
    source=pool.read(args.parent/'source.json')
    source.update(same_machine_parent=str(args.parent.resolve()),runtime_thread_return_stages=['actual-System-Thread-return'])
    pool.write(args.output/'source.json',source)
    directory=args.output/'map-0';directory.mkdir()
    for name in('map.c','map.h','map.so','lifted.inc','build.json','source-receipt.json'):
        shutil.copy2(args.parent/'map-0'/name,directory/name)
    _,bus,arch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x9b768,0,0)
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
    before=prior.svc.initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[]
    engine=pool.load_abi(args.artifact_root).Native(bus,arch,frame,directory/'map.so')
    outcome=engine.run(0x7c34)
    pool.write(args.output/'actual-System-Thread-return.json.gz',snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port,result=outcome,accesses=list(bus.accesses),target_saved_before_check=True))
    report=dict(status='TARGET_STORED',parent_guest_replay=0,new_RAM_inputs=0,
        new_register_values=0,new_counter_observations=0,
        pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)))
    pool.write(args.output/'checks.json',report)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,default in[
        ('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-worker-switch'),
        ('output','../../ane-mmu-runtime-thread-return')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--oracle-only',action='store_true')
    run(p.parse_args())
