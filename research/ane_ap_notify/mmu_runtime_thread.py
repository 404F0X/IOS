"""Continue the original7c14 caller into its own first System Thread factory."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_peripherals as prior
import bootstrap_adopt as old_code

boot,pool,snapshot=prior.boot,prior.pool,prior.snapshot
Architecture=prior.Architecture
# Reuse only known target instruction windows, never old component state.
EXTRA=old_code.EXTRA+((0x9b620,0x9b764),(0x9b768,0x9b850),
                      (0x94754,0x94770),(0x9b958,0x9b990),(0x9baa8,0x9bb28),
                      (0x9b170,0x9b200),(0x9f7ac,0x9f80c),(0xa4a50,0xa4a98))
BOUNDARY=0x9b764


def build(args):
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    return prior.restore_checkpoint(payload,artifact_root,directory,stage)


def admit_counter_series(args,source,arch,frame):
    values=args.counter_samples
    assert args.resume and(frame.pc,frame.error,frame.detail)==(0x94644,3,0xd53be028)
    assert values and all(type(v)is int and 0<=v<1<<64 for v in values)
    word,mnemonic,operands=arch.sites[frame.pc]
    assert word==frame.detail and mnemonic=='mrs'and operands.split(',')[1].strip()=='cntpct_el0'
    plan=arch.inputs['counter_observations']
    assert plan['position']==len(plan['observations'])==len(plan['transactions'])
    observations=[dict(pc=int(frame.pc),word=word,value=value)for value in values]
    record=dict(native_observation=False,
        source='explicit finite CLI --counter-samples; every item independently declared',
        input_frame=pool.frame_json(frame),position=plan['position'],observations=observations,
        request_binding='each actual read must match this original PC and word; exhaustion remains strict',
        inferred_from_previous_samples=False,new_RAM_inputs=0)
    path=args.output/('counter-series-'+str(plan['position'])+'-'+hex(frame.pc)[2:]+'.json')
    assert not path.exists(),'retain the prior finite trace admission'
    pool.write(path,record);plan['observations'].extend(observations)
    source.setdefault('runtime_thread_counter_series',[]).append(record)


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    counters=args.counter_samples if args.counter_samples is not None else[]if args.counter_sample is None else[args.counter_sample]
    if args.bind_only:
        binding,_=build(args)
        pool.write(args.output/'bound-words.json',dict(words=binding[1],guest_instructions=0,parent_restored=False))
        print(json.dumps(dict(status='BOUND_ONLY_PARENT_NOT_EXECUTED',words=len(binding[0]))));return
    checked=pool.read((args.output if args.resume else args.parent)/'checks.json');assert checked['status'].startswith('PASS'),checked['status']
    if not args.resume:
        assert not(args.output/'checkpoint.json.gz').exists(),'saved target exists; consume it'
        pool.write(args.output/'experiment.json',dict(
            hypothesis='the actual7c14 caller produces its System Thread arguments and constructs/adopts that thread on its own reset heap, preserving real EL1t/SPSel0 and DAIF',
            expected='real thread/context/registry/current publication, then first actual SVC request or a strict missing input',
            parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=0,
            allocation_return_services=0,foreign_context_or_CPU_imported=False))
    previous_source=pool.read(args.output/'source.json')if args.resume else None
    if(args.resume and(args.cold_file_constant or counters)
       and previous_source['runtime_thread_added_windows']==[[hex(a),hex(b)]for a,b in EXTRA]
       and(args.output/'map-0'/'map.so').is_file()):
        words=previous_source['words'];code={int(pc,16):bytes.fromhex(word)for pc,word,_,_ in words}
        directory=args.output/'map-0'
    else:
        binding,directory=build(args);code,words,_,_=binding
    parent,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.output if args.resume else args.parent)
    if args.resume:
        if args.cold_file_constant:assert(frame.pc,frame.error,frame.detail)==(0x9b2e8,1,0xd4120)
        elif counters:assert(frame.pc,frame.error,frame.detail)==(0x94644,3,0xd53be028)
        else:assert frame.error==2,'only bind an actual missing-code boundary'
    else:assert(frame.pc,frame.error)==(0x7c14,0)
    assert all(code[a]==word for a,word in bus.code.items())
    arch=Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=pool.read((args.output if args.resume else args.parent)/'source.json')
    stages=source.get('runtime_thread_stages',[])
    name=('actual-runtime-thread-counters-'+str(len(stages))+'-'+hex(frame.pc)[2:]if args.counter_samples is not None else
        'actual-runtime-thread-counter-'+str(len(stages))+'-'+hex(frame.pc)[2:]if args.counter_sample is not None else
        'actual-runtime-thread-constant-d4120'if args.cold_file_constant else
        'actual-runtime-thread'if not args.resume else'actual-runtime-thread-code-'+hex(frame.pc)[2:])
    assert name not in stages,'completed target must not replay'
    source.update(words=words,same_machine_parent=str(args.parent.resolve()),runtime_thread_stages=stages,
        runtime_thread_added_windows=[[hex(a),hex(b)]for a,b in EXTRA],
        original_argument_producer='7c14..7c30: System Thread,1,0,0,0,1;9b20c/210 zeroW6/X7',
        parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=len(counters),
        allocation_return_services=0,foreign_context_or_CPU_imported=False)
    if args.cold_file_constant:
        admission=types.SimpleNamespace(payload=args.payload,output=args.output,
            resume=True,cold_constant=True,cold_tunables=False,cold_power_word=False,
            accept_irq_programming=False,accept_mailbox_write=False,frequency=None,
            irq_read32=None,irq_enable_read32=None)
        prior.admit_cold_file_data(admission,source,bus,arch,frame)
    if args.counter_sample is not None:
        admission=types.SimpleNamespace(**vars(args),sysreg_read=None,device_read64=None,
            frequency=None,irq_enable_read32=None,irq_read32=None,accept_sysreg_write=False,
            accept_irq_programming=False,accept_mailbox_write=False,cold_power_word=False,
            cold_tunables=False,cold_constant=False)
        prior.admit_counter_sample(admission,source,arch,frame)
    if args.counter_samples is not None:admit_counter_series(args,source,arch,frame)
    pool.write(args.output/'source.json',source)
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
    before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
    port_before=bus.device_io.state()
    bus.accesses=[];frame.error=frame.detail=0;outcome=engine.run(BOUNDARY)
    target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
        initial_device_io=port_before,result=outcome,accesses=list(bus.accesses))
    pool.write(args.output/(name+'.json.gz'),target);stages.append(name);pool.write(args.output/'source.json',source)
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_status=checked['status'],parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=len(counters),
        allocation_return_services=0,stages=stages,rows=checked.get('rows',[]))
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-peripherals'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-thread')]:p.add_argument('--'+key,type=Path,default=Path(default))
    p.add_argument('--resume',action='store_true');p.add_argument('--bind-only',action='store_true')
    p.add_argument('--cold-file-constant',action='store_true',help='resume only actual9B2E8/D4120 through the shared cold-file proof; no supplied data value')
    counters=p.add_mutually_exclusive_group()
    counters.add_argument('--counter-sample',type=lambda s:int(s,0),help='one independent non-native CNTPCT observation at the saved94644; never reuse a consumed sample')
    counters.add_argument('--counter-samples',nargs='+',type=lambda s:int(s,0),help='explicit finite independent CNTPCT observations, each bound to original94644; no generated/default samples')
    args=p.parse_args()
    assert not args.cold_file_constant or args.resume,'cold-file admission requires the saved actual read fault'
    assert args.counter_sample is None or(args.resume and not args.cold_file_constant),'counter admission requires its own saved actual MRS fault'
    assert args.counter_samples is None or(args.resume and not args.cold_file_constant),'finite counter trace requires its own saved actual MRS fault'
    run(args)
