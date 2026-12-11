"""Exercise strict AT installation through the actual established C callback."""
from __future__ import annotations
import argparse,copy,ctypes as C,json
from pathlib import Path
import mmu_runtime_tlbi as runtime
from mmu_at import install_s1e1r,SYS_AT


OLD_PAR=0x13579BDF
DESTINATION=0x2468ACE013579BDF
CASES=(dict(name='unsupported_AT_VA_width',mode='native_run',AT_X8=1<<40),
       dict(name='missing_MAIR_callback',mode='direct_native_ctypes_callback',remove='mair_el1'))


def produce(args,case):
    """Persist inputs and complete observations before any result assertion."""
    p=runtime.pool;ip=args.output/(case['name']+'-input.json');tp=args.output/(case['name']+'-target.json')
    if tp.exists():
        initial,target=p.read(ip),p.read(tp)
        assert initial['case']==case,'changed inputs require a distinct case name'
        return initial,target,False
    assert not ip.exists(),'input exists without target; do not silently rerun'
    saved,bus,arch,frame,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.parent,'actual-runtime-TLBI-code-967d0')
    assert(frame.pc,frame.error,frame.detail)==(0x967e8,3,SYS_AT)
    arch.values['par_el1']=OLD_PAR
    if'AT_X8'in case:frame.x[8]=case['AT_X8']
    if'remove'in case:
        arch.values.pop(case['remove'],None);arch.inputs.pop(case['remove'],None)
    frame.error=frame.detail=0
    install_s1e1r(bus,arch)
    calls=[];operation=arch.operation
    def observe(pc,word,a,b):
        calls.append(dict(pc=hex(pc),word=hex(word),a=hex(a),b=hex(b)))
        return operation(pc,word,a,b)
    arch.operation=observe
    abi=p.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,args.parent/'map-0/map.so')
    before_ram=dict(bus.bytes)
    initial=dict(case=case,base_checkpoint=str((args.parent/'actual-runtime-TLBI-code-967d0.json.gz').resolve()),
        RAM_source='base_checkpoint.ram_overlay; no RAM fixture changes',RAM_bytes=len(before_ram),
        input_frame=p.frame_json(frame),Frame_raw=bytes(frame).hex(),architecture=arch.state(),
        fixture_old_PAR=hex(OLD_PAR),native_hardware_input=False,mmio_writes=copy.deepcopy(bus.mmio_writes),
        memory_diagnostics=dict(fetches=bus.fetches,walk_count=bus.walk_count),
        destination_before=hex(DESTINATION)if case['mode']=='direct_native_ctypes_callback'else None)
    p.write(ip,initial)
    bus.accesses=[];destination=C.c_uint64(DESTINATION)
    if case['mode']=='native_run':
        returned=None;outcome=engine.run(0x967ec)
    else:
        # This is Native's real CFUNCTYPE closure from engine.py:330, entered
        # through its C function pointer; no substitute try/except callback.
        returned=engine.arch_callback(None,int(frame.pc),SYS_AT,int(frame.x[8]),0,C.byref(destination))
        outcome=engine.stop
    target=dict(frame=p.frame_json(frame),Frame_raw=bytes(frame).hex(),error=int(frame.error),detail=hex(frame.detail),
        outcome=outcome,callback_returned=returned,callback_calls=calls,architecture=arch.state(),
        RAM_changes=p.pack_overlay(before_ram,bus.bytes),RAM_removed=[hex(a)for a in before_ram.keys()-bus.bytes.keys()],
        RAM_bytes=len(bus.bytes),mmio_writes=bus.mmio_writes,accesses=list(bus.accesses),
        memory_diagnostics=dict(fetches=bus.fetches,walk_count=bus.walk_count),
        destination_after=hex(destination.value)if case['mode']=='direct_native_ctypes_callback'else None,
        native_runner_invocations=engine.invocations)
    p.write(tp,target)
    return p.read(ip),p.read(tp),True


def check(args):
    p=runtime.pool;args.output.mkdir(parents=True,exist_ok=True)
    # These saved HPD0 files are historical observations, never execution inputs.
    guard_input=p.read(args.output/'unsupported_HPD0-input.json')
    guard=p.read(args.output/'unsupported_HPD0-target.json')
    p.write(args.output/'adapter-negative-experiment.json',dict(
        hypothesis='valid fetch plus an out-of-range AT operand reaches the real original instruction; a direct call through Native.arch_callback isolates the missing-MAIR adapter from fetch prerequisites',
        expected='both actual CFUNCTYPE callbacks return strict rejection; PAR, all architectural Frame fields/RAM/architecture remain; native_run only changes error/detail diagnostics',
        native_origin='retained pending967e8 checkpoint; independent negative branches, no original Bus mutation',
        inputs=list(CASES),historical_HPD0='saved fetch guard, not AT callback evidence; consume without replay',parent_guest_replay=0))
    observations=[produce(args,case)for case in CASES]
    # Every new input and target is now durable; checks below consume those files.
    assert guard['error']==1 and guard['detail']=='0x967e8'
    assert guard['outcome'][0]=='strict'and guard['outcome'][1][0][0]=='unsupported translation regime'
    assert guard_input['input_frame']==guard['frame']and guard_input['architecture']==guard['architecture']
    assert guard['RAM_changes']==[]
    rows=[];abi=p.load_abi(args.artifact_root)
    for initial,target,_ in observations:
        case=initial['case'];calls=target['callback_calls']
        assert len(calls)==1 and calls[0]['pc']=='0x967e8'and calls[0]['word']==hex(SYS_AT)
        assert target['outcome'][0]=='strict'
        reason=target['outcome'][1][0]
        if case['name']=='unsupported_AT_VA_width':
            assert reason==['unsupported AT regime',[['outside low40-bit VA scope',1<<40]]]
            assert calls[0]['a']==hex(1<<40)
            assert(target['error'],target['detail'],target['native_runner_invocations'])==(3,hex(SYS_AT),1)
            expected=abi.Frame.from_buffer_copy(bytes.fromhex(initial['Frame_raw']));expected.error=3;expected.detail=SYS_AT
            assert target['Frame_raw']==bytes(expected).hex()
            assert target['memory_diagnostics']['fetches']-initial['memory_diagnostics']['fetches']==1
            assert target['callback_returned']is None
        else:
            assert reason==['missing register','mair_el1']
            assert target['Frame_raw']==initial['Frame_raw']
            assert(target['error'],target['detail'],target['native_runner_invocations'])==(0,'0x0',0)
            assert target['callback_returned']==0 and target['destination_after']==initial['destination_before']
            assert target['memory_diagnostics']==initial['memory_diagnostics']and target['accesses']==[]
        assert target['frame']==initial['input_frame']
        assert target['architecture']==initial['architecture']
        assert target['architecture']['values']['par_el1']==OLD_PAR
        assert target['RAM_changes']==target['RAM_removed']==[]and target['RAM_bytes']==initial['RAM_bytes']
        assert target['mmio_writes']==initial['mmio_writes']
        rows.append(dict(case=case['name'],mode=case['mode'],status='PASS',reason=reason,
            original_PC='0x967e8',AT_archop_callbacks=1,guest_instructions_retired=0,
            PAR_unchanged=hex(OLD_PAR),complete_architectural_Frame_RAM_architecture_equal=True,
            full_800B_Frame_equal='only strict error/detail diagnostics differ'if case['mode']=='native_run'else True))
    report=dict(status='PASS_AT_NATIVE_CALLBACK_STRICT_STOPS',cases=rows,parent_guest_replay=0,
        guest_instructions_retired=0,native_AT_instruction_attempts=1,native_runner_invocations=1,
        direct_native_ctypes_callback_invocations=1,native_archop_callbacks=2,old_AT_inputs_replayed=0,
        saved_targets_consumed=sum(not made for _,_,made in observations),
        historical_HPD0=dict(status='PASS_FETCH_GUARD',pc='0x967e8',error=1,
            reason=guard['outcome'][1][0],AT_callback_reached=False,replayed=False),
        target_saved_before_comparison=True,native_unknown_checkpoint_preserved=True)
    p.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-tlbi'),('output','../../ane-mmu-at-adapter')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
