"""Continue the reset machine's own service worker after its first ERET."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_thread_svc as prior

boot,pool,snapshot=prior.boot,prior.pool,prior.snapshot
Architecture=prior.Architecture
EXTRA=((0x9c254,0x9c268),(0xa3d18,0xa3f50),(0xa5118,0xa5120),
       (0xa3fc4,0xa42c8),(0xa51a0,0xa51b8),(0xa50e0,0xa50fc),
       (0xa3f80,0xa3fc4),(0xa50bc,0xa50cc),(0x9cbe4,0x9ccb0),
       (0xa42c8,0xa42d0),(0xa3f50,0xa3f80),(0xa5810,0xa581c),
       (0x98530,0x985c4),(0xa5780,0xa5794),(0xa5044,0xa505c),(0xa510c,0xa5118),
       (0x9ec3c,0x9eec4),(0xa1ecc,0xa203c),(0x9defc,0x9df44),(0xa5144,0xa514c),
       (0xa5070,0xa5084),(0xa229c,0xa2314),(0xa24b4,0xa24fc),
       (0xa51b8,0xa51d0),(0xa54a4,0xa54ac),(0x9b958,0x9b964),(0x8830,0x8874),
       (0xa10e4,0xa1168),(0xa1054,0xa107c),(0xa5634,0xa563c),(0xa5038,0xa5044))
BOUNDARY=0x9b764
PHASE_BOUNDARIES=(0xa3f24,0xa4084)


def build(args):
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    return prior.restore_checkpoint(payload,artifact_root,directory,stage)


def check_original(args):
    from mmu_runtime_thread_check import original
    source=pool.read(args.output/'source.json');rows=[]
    if not(args.output/'map-0/map.so').is_file():build(args)
    for name in source['runtime_worker_stages']:
        cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=pool.read(cache)
        else:
            target=pool.read(args.output/(name+'.json.gz'))
            _,bus,arch,_,_=restore_checkpoint(args.payload,args.artifact_root,args.output,name)
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);pool.write(cache,oracle)
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle))
    report=pool.read(args.output/'checks.json')
    report.update(status='PASS_SAVED_SAME_RESET_WORKER_ORIGINAL_STAGES',rows=rows,
        original_instructions=sum(row['instructions']for row in rows),parent_guest_replay=0)
    pool.write(args.output/'checks.json',report)
    saved=pool.read(args.output/'checkpoint.json.gz');saved['check']=report
    pool.write(args.output/'checkpoint.json.gz',saved)
    print(json.dumps(dict(status=report['status'],instructions=report['original_instructions'])))


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if args.oracle_only:return check_original(args)
    origin=args.output if args.resume else args.parent
    checked=pool.read(origin/'checks.json');assert checked['status'].startswith('PASS')
    if not args.resume:
        assert not(args.output/'checkpoint.json.gz').exists(),'consume the existing target instead of replaying it'
        pool.write(args.output/'experiment.json',dict(
            hypothesis='the real reset-produced worker enters9C254, calls its own A3D18 service-table callback and uses only this Bus state until its first wait/SVC or unavailable input',
            expected='service worker setup and its actual pending-work or wait path; no older23C84 manager handshake',
            parent_guest_replay=0,new_RAM_inputs=0,new_register_inputs=0,
            allocation_return_services=0,foreign_context_or_CPU_imported=False))
    previous=pool.read(origin/'source.json')
    if(args.resume and
       previous.get('runtime_worker_added_windows')==[[hex(a),hex(b)]for a,b in EXTRA]and
       (args.output/'map-0/map.so').is_file()):
        words=previous['words'];code={int(a,16):bytes.fromhex(w)for a,w,_,_ in words}
        directory=args.output/'map-0'
    else:
        binding,directory=build(args);code,words,_,_=binding
    _,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,origin)
    if args.resume:
        if args.counter_samples:assert(frame.pc,frame.error,frame.detail)==(0x94644,3,0xd53be028)
        else:assert frame.error==2 or(frame.error==0 and frame.pc in PHASE_BOUNDARIES),\
            'only continue the actual missing-code or saved real caller boundary'
    else:assert(frame.pc,frame.sp,frame.error)==(0x9c254,0x2000583c80,0)
    assert all(code[pc]==word for pc,word in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=pool.read(origin/'source.json')
    stages=source.get('runtime_worker_stages',[])
    name=('actual-worker-entry'if not args.resume else
        'actual-worker-counters-'+str(len(stages))if args.counter_samples else
        'actual-worker-continue-'+str(len(stages))+'-'+hex(frame.pc)[2:]if not frame.error else
        'actual-worker-code-'+hex(frame.pc)[2:])
    assert name not in stages,'saved worker stage must not replay'
    source.update(words=words,runtime_worker_stages=stages,
        runtime_worker_added_windows=[[hex(a),hex(b)]for a,b in EXTRA],
        same_machine_parent=str(args.parent.resolve()),parent_guest_replay=0,
        new_RAM_inputs=0,new_register_inputs=0,foreign_context_or_CPU_imported=False)
    if args.counter_samples:
        prior.prior.admit_counter_series(args,source,arch,frame)
    pool.write(args.output/'source.json',source)
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
    before=prior.initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[];frame.error=frame.detail=0
    engine=pool.load_abi(args.artifact_root).Native(bus,arch,frame,directory/'map.so')
    boundary=args.stop_before if args.stop_before is not None else BOUNDARY
    assert boundary in(BOUNDARY,*PHASE_BOUNDARIES),'only real transition/callback caller boundaries are added'
    outcome=engine.run(boundary)
    pool.write(args.output/(name+'.json.gz'),snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port,result=outcome,accesses=list(bus.accesses),target_saved_before_check=True))
    stages.append(name);pool.write(args.output/'source.json',source)
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_status=checked['status'],parent_guest_replay=0,new_RAM_inputs=0,new_register_inputs=0,
        new_counter_observations=len(args.counter_samples or []),stages=stages)
    pool.write(args.output/'checks.json',report)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,default in[
        ('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-thread-svc'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-worker')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--resume',action='store_true')
    p.add_argument('--oracle-only',action='store_true',help='compare only new saved worker words; consume cached passes')
    p.add_argument('--counter-samples',nargs='+',type=lambda s:int(s,0),
        help='finite explicit software observations at the actual saved94644; no generated/default values')
    p.add_argument('--stop-before',type=lambda s:int(s,0),
        help='optional real A3F24/A4084 caller boundary for independent component C')
    args=p.parse_args()
    assert not args.counter_samples or(args.resume and not args.oracle_only)
    run(args)
