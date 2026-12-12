"""Continue this reset's resource pools, Task worker/return and ISR construction."""
from __future__ import annotations
import argparse,ast,inspect,json,types
from pathlib import Path
import mmu_runtime_gpio as prior

pool,snapshot,Architecture=prior.pool,prior.snapshot,prior.Architecture


def static_windows(path,name):
    """Read only an already-established literal code-window list, no runtime."""
    for node in ast.parse(path.read_text(encoding='utf-8')).body:
        if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id==name for t in node.targets):
            return ast.literal_eval(node.value)
    raise KeyError((str(path),name))


HERE=Path(__file__).parent
EXTRA=((0x7ca4,0x7cac),(0x1dc20,0x1dffc),(0x340c4,0x341a4),
       (0x2ae44,0x2af20),(0x37378,0x373fc),(0x3ab3c,0x3ac18),
       (0xa4490,0xa4714),(0x9bf28,0x9bf84),(0x9b648,0x9b66c),
       (0xa514c,0xa5160),(0xa51a0,0xa51b8),(0x5524,0x5674),(0x93ca8,0x93db8))
EXTRA+=static_windows(HERE/'resource_pool.py','MAIN')
EXTRA+=static_windows(HERE/'semaphore_pool.py','WINDOWS')
EXTRA+=static_windows(HERE.parent/'ane_worker/owner_windows.py','WINDOWS')
EXTRA+=static_windows(HERE/'owner_native_chain.py','EXTRA')
BOUNDARY=0x7cac
STEP_BUDGET=1000000
ISR_WINDOWS=((0x7cac,0x7cc8),(0x8acc,0x8af0),(0x276e0,0x27cc4),(0x93bec,0x93ca8))
TERMINATOR_WINDOWS=((0x9dd6c,0x9df50),(0x9ff30,0xa0060),(0x9c4bc,0x9c5b0),
    (0x9aaac,0x9ac74),(0xa51a0,0xa51b8),(0xa557c,0xa558c),(0xa5880,0xa5888),
    (0xa5120,0xa512c),(0xa51d8,0xa51f4))


def build(args):
    later=any(getattr(args,n,False)for n in('task_terminator','environment_return','isr_manager'))
    windows=EXTRA+(TERMINATOR_WINDOWS if later else())+(ISR_WINDOWS if getattr(args,'isr_manager',False)else())
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+windows))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    return prior.restore_checkpoint(payload,artifact_root,directory,stage)


def original(bus,arch,target,output):
    """Compare budget yields at the exact retired-word count, not an earlier loop visit."""
    from mmu_runtime_thread_check import original as compare
    if target['error']!=8:return compare(bus,arch,target,output)
    previous=inspect.getsource
    def source(function):
        text=previous(function)
        if function.__code__ is pool.original_check.__code__:
            marker='        if pc == final_pc:'
            assert text.count(marker)==1
            text=text.replace(marker,'        if pc == final_pc and len(executed)=='+str(STEP_BUDGET)+':')
        return text
    inspect.getsource=source
    try:
        result,observed=compare(bus,arch,target,output)
        assert result['instructions']==STEP_BUDGET
        result['stop_reason']='exact native execution budget; no missing fetch or input'
        return result,observed
    finally:inspect.getsource=previous


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    isr=args.isr_manager;terminator=args.task_terminator;returning=args.environment_return
    entry,boundary=((0x9b768,0x7cac)if returning else(0x9c254,0)if terminator else
                    (0x7cac,0x7cc8)if isr else(0x7ca4,BOUNDARY))
    key=('runtime_task_terminator_stages'if terminator else
         'runtime_environment_return_stages'if returning else
         'runtime_isr_manager_stages'if isr else'runtime_environment_stages')
    tag=('actual-CEnvironment-return'if returning else'actual-TASKTERMINATOR'if terminator else
         'actual-ISRManager'if isr else'actual-CEnvironment')
    if args.oracle_only:
        return prior.check_original(args,key,
            'PASS_SAVED_CENVIRONMENT_RETURN_ORIGINAL_STAGES'if returning else
            'PASS_SAVED_TASK_TERMINATOR_ORIGINAL_STAGES'if terminator else
            'PASS_SAVED_ISR_MANAGER_ORIGINAL_STAGES'if isr else'PASS_SAVED_CENVIRONMENT_ORIGINAL_STAGES',build,original)
    origin=args.output if args.resume else args.parent
    checked=pool.read(origin/'checks.json');assert checked['status'].startswith('PASS')
    if not args.resume:
        assert not(args.output/'checkpoint.json.gz').exists(),'consume the saved target'
        pool.write(args.output/'experiment.json',dict(
            hypothesis=('the actual restored9B768 System Thread unwinds its current factory stack, publishes the produced Task worker and TaskPool, obtains and signals the print semaphore, and returns the original CEnvironment caller7CAC'if returning else
                'the newly selected9C254/9DD6C TASKTERMINATOR uses its own produced stack/context and once/TLS state, then waits on the actual50AA20 semaphore and requests scheduling until the first strict dependency'if terminator else
                'the actual7CAC caller allocates60, invokes8ACC/276E0 on this reset, initializes four192-node ISR inventories and publishes environment+108 before7CC8'if isr else
                'the actual7CA4 caller invokes CEnvironment1DC20, allocates and initializes its Queue/Mailbox/Resource/Semaphore/Signal/Timer/Task inventories on this reset and returns7CAC'),
            expected='real object/heap/registry/pool initialization or a precise missing input',
            parent_guest_replay=0,new_RAM_inputs=0,new_register_values=0,
            allocation_return_services=0,foreign_RAM_or_CPU_imported=False,
            old_component_reuse='literal known instruction windows and C algorithms only'))
    # restore_checkpoint also loads its map library. Build code additions before
    # that first dlopen; overwriting an already-loaded path retains its old code.
    saved_origin=pool.read(origin/'checkpoint.json.gz')
    reuse=args.resume and(saved_origin['error']==8 or args.cold_constant or args.counter_samples)
    if reuse:
        words=pool.read(origin/'source.json')['words']
        code={int(w[0],16):bytes.fromhex(w[1])for w in words}
        directory=args.output/'map-0';assert(directory/'map.so').is_file()
    else:
        binding,directory=build(args);code,words,_,_=binding
    _,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,origin)
    if args.resume:assert frame.error in(2,8)or(args.cold_constant and
        (frame.pc,frame.error,frame.detail)==(0x377e8,1,0xd88a8))or(args.counter_samples and
        (frame.pc,frame.error,frame.detail)==(0x94644,3,0xd53be028)),'bind code, continue a budget yield, or supply the actual requested input'
    else:assert(frame.pc,frame.error)==(entry,0)
    assert all(code[pc]==word for pc,word in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=pool.read(origin/'source.json');stages=source.get(key,[])
    if args.cold_constant:
        from mmu_runtime_peripherals import admit_cold_file_data
        options=argparse.Namespace(**dict(vars(args),cold_tunables=False,cold_power_word=False,
            accept_irq_programming=False,accept_mailbox_write=False,frequency=None,
            irq_read32=None,irq_enable_read32=None))
        admit_cold_file_data(options,source,bus,arch,frame,((0x377e8,1,0xd88a8),))
        source.setdefault('runtime_environment_cold_constants',[]).append(source['peripheral_cold_constants'][-1])
    if args.counter_samples:
        from mmu_runtime_thread import admit_counter_series
        admit_counter_series(args,source,arch,frame)
    name=(tag if not args.resume else
          tag+'-cold-constant-'+hex(frame.detail)[2:]if args.cold_constant else
          tag+'-counters-'+str(len(stages))+'-'+hex(frame.pc)[2:]if args.counter_samples else
          tag+'-budget-'+str(len(stages))+'-'+hex(frame.pc)[2:]if frame.error==8 else
          tag+'-code-'+hex(frame.pc)[2:]+'-'+str(len(stages)))
    assert name not in stages,'saved environment stages must not replay'
    source[key]=stages
    window_key=('runtime_environment_return_added_windows'if returning else
                'runtime_task_terminator_added_windows'if terminator else
                'runtime_isr_manager_added_windows'if isr else'runtime_environment_added_windows')
    source[window_key]=[[hex(a),hex(b)]for a,b in(
        EXTRA+TERMINATOR_WINDOWS+ISR_WINDOWS if isr else
        EXTRA+TERMINATOR_WINDOWS if terminator or returning else EXTRA)]
    source.update(words=words,
        same_machine_parent=str(args.parent.resolve()),parent_guest_replay=0,
        new_RAM_inputs=0,new_register_values=0,foreign_RAM_or_CPU_imported=False)
    pool.write(args.output/'source.json',source)
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes)
    before=prior.builder.svc.initial_architecture(bus,arch);port=bus.device_io.state()
    bus.accesses=[];frame.error=frame.detail=0
    engine=pool.load_abi(args.artifact_root).Native(bus,arch,frame,directory/'map.so')
    outcome=engine.run(boundary)
    pool.write(args.output/(name+'.json.gz'),snapshot(bus,arch,frame,
        initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port,result=outcome,accesses=list(bus.accesses),target_saved_before_check=True))
    stages.append(name);pool.write(args.output/'source.json',source)
    report=dict(status='TARGET_STORED',parent_guest_replay=0,new_RAM_inputs=0,new_register_values=0,
        new_counter_observations=len(args.counter_samples or[]),
        pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),stages=stages)
    pool.write(args.output/'checks.json',report)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name,default in[
        ('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-mmu-runtime-gpio'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-environment')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--resume',action='store_true');p.add_argument('--oracle-only',action='store_true')
    p.add_argument('--cold-constant',action='store_true')
    p.add_argument('--counter-samples',nargs='+',type=lambda v:int(v,0))
    phases=p.add_mutually_exclusive_group()
    phases.add_argument('--isr-manager',action='store_true',help='next phase; set parent to the completed environment and choose a new output directory')
    phases.add_argument('--task-terminator',action='store_true',help='run the newly selected task worker from its actual ERET checkpoint')
    phases.add_argument('--environment-return',action='store_true',help='continue the restored System Thread through TaskPool and CEnvironment return')
    run(p.parse_args())
