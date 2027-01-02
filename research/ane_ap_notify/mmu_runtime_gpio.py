"""Continue the current reset's configuration caller through GPIO creation."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_thread_return as prior

pool,snapshot=prior.pool,prior.snapshot
builder=prior.prior
Architecture=builder.svc.Architecture
EXTRA=((0x7c34,0x7ca4),(0x8874,0x88a8),(0x2205c,0x2210c),
       (0x940b4,0x94138),(0x323c4,0x3273c),(0x32f4c,0x32f50),
       (0x32e04,0x32ef8),(0xbc60,0xbc80),(0x93ac8,0x93b4c),(0x2cf5c,0x2cf6c))
BOUNDARY=0x7ca4


def build(args):
    return types.FunctionType(builder.build.__code__,dict(vars(builder),EXTRA=builder.EXTRA+EXTRA))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    return prior.restore_checkpoint(payload,artifact_root,directory,stage)


def check_original(args,stage_key='runtime_gpio_stages',status='PASS_SAVED_CONFIG_GPIO_ORIGINAL_STAGES',rebuilder=None,original_oracle=None):
    from mmu_runtime_thread_check import original
    original=original_oracle or original
    source=pool.read(args.output/'source.json');rows=[]
    if not(args.output/'map-0/map.so').is_file():(rebuilder or build)(args)
    for name in source[stage_key]:
        cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=pool.read(cache)
        else:
            target=pool.read(args.output/(name+'.json.gz'))
            _,bus,arch,_,_=restore_checkpoint(args.payload,args.artifact_root,args.output,name)
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);pool.write(cache,oracle)
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle))
    report=pool.read(args.output/'checks.json')
    report.update(status=status,rows=rows,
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
        assert not(args.output/'checkpoint.json.gz').exists(),'consume the existing GPIO target'
        pool.write(args.output/'experiment.json',dict(
            hypothesis='the actual7C34 caller initializes configuration fields, allocates50 and constructs/registers its GPIO object before publishing config+140',
            expected='real allocator, parent registry and vtable setters to7CA4 or the first exact dependency',
            parent_guest_replay=0,new_RAM_inputs=0,new_register_values=0,
            allocation_return_services=0,foreign_RAM_or_CPU_imported=False,
            data_not_code=['B0150..B0170 SIMD constants','B46CE..B46D3 GPIO string','D41B0/D4850/D4E80/D4EB8 vtables']))
    binding,directory=build(args);code,words,_,_=binding
    _,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,origin)
    if args.resume:assert frame.error==2,'only bind the actual new code dependency'
    else:assert(frame.pc,frame.error)==(0x7c34,0)
    assert all(code[pc]==word for pc,word in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=pool.read(origin/'source.json');stages=source.get('runtime_gpio_stages',[])
    name='actual-config-GPIO'if not args.resume else'actual-config-GPIO-code-'+hex(frame.pc)[2:]
    assert name not in stages,'saved GPIO stages must not replay'
    source.update(words=words,runtime_gpio_stages=stages,
        runtime_gpio_added_windows=[[hex(a),hex(b)]for a,b in EXTRA],
        same_machine_parent=str(args.parent.resolve()),parent_guest_replay=0,
        new_RAM_inputs=0,new_register_values=0,foreign_RAM_or_CPU_imported=False)
    pool.write(args.output/'source.json',source)
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
    before=builder.svc.initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[];frame.error=frame.detail=0
    engine=pool.load_abi(args.artifact_root).Native(bus,arch,frame,directory/'map.so')
    outcome=engine.run(BOUNDARY)
    pool.write(args.output/(name+'.json.gz'),snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port,result=outcome,accesses=list(bus.accesses),target_saved_before_check=True))
    stages.append(name);pool.write(args.output/'source.json',source)
    report=dict(status='TARGET_STORED',parent_guest_replay=0,new_RAM_inputs=0,new_register_values=0,
        pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),stages=stages)
    pool.write(args.output/'checks.json',report)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,default in[
        ('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-thread-return'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-gpio')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--resume',action='store_true');p.add_argument('--oracle-only',action='store_true')
    run(p.parse_args())
