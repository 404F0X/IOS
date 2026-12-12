"""Deliver the service worker's real preemption using its current Bus state."""
from __future__ import annotations
import argparse,json,shutil,types
from pathlib import Path
import mmu_runtime_worker as worker
import mmu_runtime_thread_svc as svc

pool,snapshot,traps=svc.pool,svc.snapshot,svc.traps
restore_checkpoint=svc.restore_checkpoint
EXTRA=((0x9c49c,0x9c4b0),(0x9cb84,0x9cbe4),(0x9c850,0x9ca84),
       (0xa589c,0xa58a4),(0xa53e8,0xa5400),(0xa5408,0xa5414))


def build(args):
    return types.FunctionType(worker.build.__code__,dict(vars(worker),EXTRA=worker.EXTRA+EXTRA))(args)


def resume_schedule(args):
    checked=pool.read(args.output/'checks.json');assert checked['status'].startswith('PASS')
    previous=pool.read(args.output/'source.json')
    if(previous.get('worker_switch_added_windows')==[[hex(a),hex(b)]for a,b in EXTRA]and
       (args.output/'map-0/map.so').is_file()):
        words=previous['words'];code={int(a,16):bytes.fromhex(w)for a,w,_,_ in words}
        directory=args.output/'map-0'
    else:
        binding,directory=build(args);code,words,_,_=binding
    _,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.output)
    if args.counter_samples:assert(frame.pc,frame.error,frame.detail)==(0x94644,3,0xd53be028)
    else:assert frame.error==2,'only bind the actual selector code dependency'
    assert all(code[pc]==word for pc,word in bus.code.items())
    arch=svc.Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=pool.read(args.output/'source.json')
    name=('actual-SVC-schedule-counters-'+str(len(source['runtime_thread_svc_stages']))if args.counter_samples else
        'actual-SVC-schedule-code-'+hex(frame.pc)[2:])
    assert name not in source['runtime_thread_svc_stages']
    source.update(words=words,worker_switch_added_windows=[[hex(a),hex(b)]for a,b in EXTRA])
    if args.counter_samples:svc.prior.admit_counter_series(args,source,arch,frame)
    pool.write(args.output/'source.json',source)
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
    before=svc.initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[];frame.error=frame.detail=0
    engine=pool.load_abi(args.artifact_root).Native(bus,arch,frame,directory/'map.so')
    outcome=engine.run(0x92d60)
    pool.write(args.output/(name+'.json.gz'),snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port,result=outcome,accesses=list(bus.accesses),target_saved_before_check=True))
    source['runtime_thread_svc_stages'].append(name);pool.write(args.output/'source.json',source)
    save_report(args,bus,arch,frame,source['runtime_thread_svc_stages'])


def save_report(args,bus,arch,frame,stages):
    report=dict(status='TARGET_STORED',parent_guest_replay=0,new_RAM_inputs=0,
        new_register_values=0,new_counter_observations=len(args.counter_samples or []),
        pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        stages=stages)
    pool.write(args.output/'checks.json',report)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    print(json.dumps(report,indent=2))


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if args.oracle_only:return svc.check_original(args)
    if args.eret:
        assert args.resume
        return svc.resume_eret(args)
    if args.resume:return resume_schedule(args)
    checked=pool.read(args.parent/'checks.json');assert checked['status'].startswith('PASS')
    assert not(args.output/'checkpoint.json.gz').exists(),'saved preemption must not replay'
    pool.write(args.output/'experiment.json',dict(
        hypothesis='the real worker preemption saves its own current context and selects/restores the previously saved System Thread context in this same reset',
        expected='second SVC vector and actual selector to92D60 or the first strict missing input',
        exception_profile=traps.PROFILE,profile_native=False,
        parent_guest_replay=0,new_RAM_inputs=0,new_register_values=0,new_counter_observations=0))
    source=pool.read(args.parent/'source.json')
    source.update(same_machine_parent=str(args.parent.resolve()),runtime_thread_svc_stages=[],
        worker_preemption=True,new_RAM_inputs=0,new_register_values=0,parent_guest_replay=0)
    pool.write(args.output/'source.json',source)
    # Executable bindings only: no state or previous successful output is copied.
    directory=args.output/'map-0';directory.mkdir()
    for name in('map.c','map.h','map.so','lifted.inc','build.json','source-receipt.json'):
        shutil.copy2(args.parent/'map-0'/name,directory/name)
    _,bus,arch,frame,_=worker.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x9b764,3,0xd4000001)
    pool.write(args.output/'before-SVC.json.gz',snapshot(bus,arch,frame))
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
    before=svc.initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[];bus.pc=int(frame.pc)
    word=int.from_bytes(bus.fetch(frame.pc),'little');assert word==0xd4000001
    event=traps.enter_svc(arch,frame,word,traps.PROFILE);frame.error=frame.detail=0
    name='actual-SVC-transition'
    pool.write(args.output/(name+'.json.gz'),snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port,accesses=list(bus.accesses),event=event,target_saved_before_check=True))
    source['runtime_thread_svc_stages'].append(name)
    engine=pool.load_abi(args.artifact_root).Native(bus,arch,frame,directory/'map.so')
    for name,boundary in [('actual-SVC-vector',0x92c70),('actual-SVC-schedule',0x92d60)]:
        initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
        before=svc.initial_architecture(bus,arch);port=bus.device_io.state()
        bus.accesses=[];outcome=engine.run(boundary)
        pool.write(args.output/(name+'.json.gz'),snapshot(bus,arch,frame,
            initial_frame=initial,initial_ram=ram,initial_architecture=before,
            initial_device_io=port,result=outcome,accesses=list(bus.accesses),target_saved_before_check=True))
        source['runtime_thread_svc_stages'].append(name)
        pool.write(args.output/'source.json',source)
        if frame.error or frame.pc!=boundary:break
    save_report(args,bus,arch,frame,source['runtime_thread_svc_stages'])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,default in[
        ('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-worker'),
        ('output','../../ane-mmu-runtime-worker-switch'),('base-map','../../ane-target-task/dma-map')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--oracle-only',action='store_true')
    p.add_argument('--resume',action='store_true');p.add_argument('--eret',action='store_true')
    p.add_argument('--counter-samples',nargs='+',type=lambda s:int(s,0),
        help='finite explicit software CNTPCT inputs only at the actual missing94644 read')
    args=p.parse_args()
    args.raw_irq_stack=False;args.fpsr=args.fpcr=None
    assert not args.counter_samples or(args.resume and not args.eret and not args.oracle_only)
    run(args)
