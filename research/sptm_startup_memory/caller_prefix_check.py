"""Reproduce the changed caller ABI without patching X20 or its save slot."""
import argparse,copy,hashlib,json,sys
from pathlib import Path
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import startup
from research.recovery.sptm_boot_base import jsonable
from research.recovery.sptm_loader_restore import overlays,relative_reference
from research.sptm_startup_memory.ctrr_control_tail_check import restore as restore_tail,rebase
from research.sptm_startup_memory.post_counter import install as install_post
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.sptm_startup_memory.caller_prefix import (B,PRODUCER,PRODUCER_END,CALLER_ENTRY,
    new_invocation,active_signers,restore_signers,PREFIX_WORDS)


def restore(args,*,expected_pc=None):
    p,old,saved=restore_tail(args,expected_pc=expected_pc)
    meta=saved['caller_prefix'];arch=install_post(p,old,meta['post_context'])
    arch.code_words.update(PREFIX_WORDS)
    arch.post_counter_state=copy.deepcopy(meta['post_state'])
    arch.cpu_context=copy.deepcopy(saved['cpu_register_context'])
    arch.counter_state=copy.deepcopy(saved['counter_state'])
    arch.ctrr_control_state=copy.deepcopy(saved['ctrr_control']['state'])
    arch.ctrr_control_tail_state=copy.deepcopy(saved['ctrr_control_tail']['state'])
    restore_signers(arch,meta['active_signers'])
    return p,arch,saved


def produce(args):
    out=args.out;out.mkdir(parents=True,exist_ok=False)
    p,old,saved=restore_tail(args);arch,previous=new_invocation(p,old)
    physical=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data'])
    original_frame=copy.deepcopy(p.state);first=len(p.domain.events)
    # Explicit new component entry precedes the actual callee prologue. Only
    # PC is staged; the real ADRP is the sole writer of the new X20 value.
    p.state['pc']=PRODUCER;prefix_initial=copy.deepcopy(p.state)
    result=startup.execute(p.route,p.token,PRODUCER-B,return_pc=PRODUCER_END,limit=2)
    assert result==dict(status='RETURNED',pc=PRODUCER_END)
    assert p.state['x'][20]==B+0x58000
    expected=copy.deepcopy(prefix_initial);expected['x'][20]=B+0x58000;expected['pc']=PRODUCER_END
    assert p.state==expected and bytes(p.backing.data)==physical and bytes(p.backing.storages[0]['data'])==stack
    p.state['pc']=CALLER_ENTRY;callee_initial=copy.deepcopy(p.state)
    try:startup.execute(p.route,p.token,CALLER_ENTRY-B,limit=200000)
    except Exception as exc:
        if not hasattr(exc,'pc')or not hasattr(exc,'why'):raise
        stop=dict(pc=p.state['pc'],reported_pc=exc.pc,reason=exc.why)
    else:raise AssertionError('expected first actual unsupported resource/service boundary')
    finally:synchronize_component_pstate(arch)
    events=p.domain.events[first:]
    saves=[e for e in events if e['kind']=='write'and e['pc']==B+0x75308]
    x20save=next(e for e in saves if e['address']==callee_initial['sp']-0x20)
    assert int.from_bytes(bytes.fromhex(x20save['value']),'little')==B+0x58000
    lrsave=next(e for e in events if e['kind']=='write'and e['pc']==B+0x7530c and e['address']==callee_initial['sp']-8)
    signed=int.from_bytes(bytes.fromhex(lrsave['value']),'little')
    proof=dict(sign_pc=hex(B+0x75300),modifier=hex(callee_initial['sp']),signed_lr=hex(signed),
        source='this new actual74fa8 BL,75300 PACIBSP and7530c STP',save_pc=hex(lrsave['pc']),save_address=hex(lrsave['address']))
    checkpoint=copy.deepcopy(saved)
    checkpoint.update(frame=p.state,execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        genter_state=arch.genter_state,gxf_control_bank=arch.control_bank,fetch_token=p.token,
        pipeline=arch.pipeline_arch.pipeline,finite_requests=p.finite.requests,cpu_register_context=arch.cpu_context,
        counter_state=arch.counter_state,counter_context=arch.counter_context)
    checkpoint['maintenance'].update(**{name:getattr(arch,name)for name in checkpoint['maintenance']})
    base=(args.checkpoint.parent/saved['ram']['path']).read_bytes()
    checkpoint['ram']['overlays']=overlays(base,p.backing.data)
    checkpoint['proofs']['new_75300_pac']=proof
    checkpoint['ctrr_control']['state']=arch.ctrr_control_state
    checkpoint['ctrr_control_tail']['state']=arch.ctrr_control_tail_state
    rebase(checkpoint,args.checkpoint,out/'continued.json')
    checkpoint['ctrr_control_tail']['source_checkpoint']=relative_reference(out/'continued.json',
        args.checkpoint.parent/saved['ctrr_control_tail']['source_checkpoint'])
    # The new prologue and later callees really wrote this independent stack.
    (out/'continued.caller-stack.bin').write_bytes(p.backing.storages[0]['data'])
    checkpoint['separate_storage'][0]['path']='continued.caller-stack.bin'
    abi=dict(kind='LAB-source-backed-caller-prefix-and-new-function-invocation',
        original_full_entry=hex(B+0x73638),new_prefix_entry=hex(PRODUCER),prefix_exit=hex(PRODUCER_END),
        new_function_call_entry=hex(CALLER_ENTRY),omitted_caller_interval=['736fc','74fa0'],
        retained_inputs=dict(cpu=hex(original_frame['x'][19]),BootArgs=hex(original_frame['x'][21]),
            Args=hex(original_frame['x'][22]),flags_pointer=hex(original_frame['x'][28]),stack=hex(original_frame['sp'])),
        mutation='only component PC handoffs; X20 written by target736f8, save by target75308',
        invocation_state='protocol cursors renewed; all architectural slots retained',
        read_samples='new explicit LAB invocation reuses declared discarded MIDR=0 sample; native M4 unknown',
        original_boot_boundary='890b0; loader/TTBR block remains unexecuted')
    checkpoint['caller_prefix']=dict(source_checkpoint=relative_reference(out/'continued.json',args.checkpoint),
        abi=abi,post_context=arch.post_counter_context,post_state=arch.post_counter_state,
        active_signers=active_signers(arch),stop=stop,
        original_frame=original_frame,prefix_initial=prefix_initial,callee_initial=callee_initial,
        target_x20_save=dict(pc=x20save['pc'],address=x20save['address'],bytes=x20save['value']))
    (out/'continued.json').write_text(json.dumps(jsonable(checkpoint),indent=2)+'\n')
    receipt=dict(result='PRODUCED',stop=stop,abi=abi,target_x20_save=checkpoint['caller_prefix']['target_x20_save'],
        new_75300_pac=proof,domain_events=len(events),new_finite_requests=len(p.finite.requests)-len(saved['finite_requests']),
        new_physical_changes=[dict(offset=row['offset'],size=len(bytes.fromhex(row['bytes'])),
            sha256=hashlib.sha256(bytes.fromhex(row['bytes'])).hexdigest())for row in overlays(physical,p.backing.data)],stack_bytes_changed=sum(v!=w for v,w in zip(stack,p.backing.storages[0]['data'])),
        old_business_checks_run=False,physical_payload_copies=0)
    (out/'production-receipt.json').write_text(json.dumps(jsonable(receipt),indent=2)+'\n')
    print(json.dumps(dict(result='PRODUCED',output=str(out),stop=stop,events=len(events))),flush=True)
    return p,arch,checkpoint


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',required=True,type=Path)
    parser.add_argument('--checkpoint',type=Path);parser.add_argument('--out',type=Path)
    a=parser.parse_args();a.checkpoint=a.checkpoint or a.artifact_root/'runs/sptm-ctrr-control-tail-20261210T194645.604923Z/continued.json'
    a.out=a.out or a.artifact_root/'runs'/('sptm-caller-prefix-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ'))
    produce(a)
