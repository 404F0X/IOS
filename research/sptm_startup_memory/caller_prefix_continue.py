"""Finish the newly discovered diagnostic block, without replaying its producers."""
import argparse,json
from pathlib import Path
from research.sptm import startup
from research.recovery.sptm_boot_base import jsonable
from research.sptm_startup_memory.caller_prefix_check import restore
from research.sptm_startup_memory.caller_prefix import B,active_signers
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate

def run(a):
    p,arch,s=restore(a,expected_pc=B+0x8acbc);first=len(p.domain.events)
    try:startup.execute(p.route,p.token,p.state['pc']-B,limit=100)
    except Exception as exc:
        assert p.state['pc']==B+0x947d4 and exc.why=='NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4'
        stop=dict(pc=p.state['pc'],reported_pc=exc.pc,reason=exc.why)
    else:raise AssertionError('real range-overlap diagnostic expected')
    synchronize_component_pstate(arch)
    s.update(frame=p.state,stack_banks=p.bank_arch.stack_context,genter_state=arch.genter_state)
    s['caller_prefix'].update(stop=stop,active_signers=active_signers(arch))
    (a.checkpoint.parent/'continued.caller-stack.bin').write_bytes(p.backing.storages[0]['data'])
    a.checkpoint.write_text(json.dumps(jsonable(s),indent=2)+'\n')
    receipt=a.checkpoint.parent/'production-receipt.json';r=json.loads(receipt.read_text())
    r.update(intermediate_missing_body_resolved=r['stop'],stop=stop,
        diagnostic_closure_words=7,diagnostic_closure_events=len(p.domain.events)-first,
        resource_gap='template pmap-io-ranges row1 [800000000,a00000000] overlaps declared LAB managed RAM [800000000,800400000]')
    receipt.write_text(json.dumps(jsonable(r),indent=2)+'\n')
    print(json.dumps(dict(result='PRODUCED',output=str(a.checkpoint),stop=stop)))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--artifact-root',required=True,type=Path);p.add_argument('--checkpoint',required=True,type=Path)
    run(p.parse_args())
