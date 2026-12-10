"""One regression: pending XS1 on an initially invalid entry, without old history."""
import argparse
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import traceback
if __package__:
    from . import adapter, startup
    from .caller_checks import prepare_owner_return
    from .owner_pac_checks import lab_config
else:
    import adapter, startup
    from caller_checks import prepare_owner_return
    from owner_pac_checks import lab_config
B = startup.B


def run(api, output):
    p = prepare_owner_return(api)  # Existing checkpoint constructor, no old cases.
    s, r = p.state, p.route
    context = copy.deepcopy(p.finite.context)
    valid = copy.deepcopy(p.finite.entries[0])
    valid.update(id='fresh-xs0-leaf', valid=True)
    invalid = copy.deepcopy(next(e for e in p.finite.entries if e['id'] == 'in-scope-xs1'))
    invalid.update(id='initially-invalid-xs1-leaf', valid=False)
    old = dict(id='initial-xs1-access', entry=invalid['id'], xs=1, complete=False)
    # Fresh provider inventory, including an old invalid translation with an
    # unfinished access. No originating invalidation request is in its history.
    finite = api.tlbi_va.FiniteTLBIArch(p.bank_arch, p.memory, s,
        context=context, entries=[valid, invalid], accesses=[old])
    assert finite.requests == []
    assert finite._validate()[invalid['id']]['valid'] is False
    initial_inventory = dict(entries=copy.deepcopy(finite.entries), accesses=copy.deepcopy(finite.accesses),
                             requests=copy.deepcopy(finite.requests))
    arch = startup.StartupArch(r.a, p.bank_arch, p.memory, s, key_b=lab_config(),
        cpu_context=dict(complete=True, world_bank=p.context['bank'], mode=1, tpidr_el2=None),
        finite=finite, pipeline_arch=r.a, scope_inventory=dict(complete=True,
            ordinary_accesses='same-CompletionMemory-synchronous-return',
            tlbi_requests='same-finite-provider-complete', other_async_operations=[]))
    r.a = arch
    arch.begin(s['pc'], p.token)
    startup.execute(r, p.token, 0x87824, return_pc=B + 0x87828)  # Actual DSB ISHST.
    s['x'][9] = (valid['va'] >> 12) & ((1 << 44) - 1)
    startup.execute(r, p.token, 0x86ed4, return_pc=B + 0x86ed8)  # Actual VALE1IS.
    assert len(finite.requests) == 1
    request = finite.requests[0]
    assert request['invalidated'] == [valid['id']]
    assert request['old_xs0_accesses'] == []
    assert request['old_all_accesses'] == [old['id']]
    assert request['status'] == 'issued-pending-old-accesses'
    epoch = p.token['epoch']
    held_memory = bytes(p.backing.data)
    stopped = p.stop(lambda: startup.execute(r, p.token, 0x87840, return_pc=B + 0x87848))
    assert stopped == dict(pc=hex(B + 0x87840), reason='NEED_STARTUP_OLD_ACCESS_COMPLETION'), stopped
    assert s['pc'] == B + 0x87840 and request['status'] == 'issued-pending-old-accesses'
    assert request['old_accesses_complete'] is False and old['complete'] is False
    assert arch.completed_requests == [] and arch.last_dsb == 0
    assert p.token['epoch'] == epoch and bytes(p.backing.data) == held_memory
    assert p.backing.integer(B + 0xa53f8) == 0x100
    assert not any(e['kind'] in ('startup-completed-barrier', 'startup-context-synchronized',
        'startup-ldsetl-release') and e['pc'] != B + 0x87824 for e in p.domain.events)
    # Explicit completion input; retry the exact stopped DSB and its real ISB.
    old['complete'] = True
    completion = p.domain._record('explicit-scheduler-input', 'old-access-completed', None, None, 0,
                                  access=old['id'])
    resumed = startup.execute(r, p.token, s['pc'] - B, return_pc=B + 0x87848)
    assert resumed == dict(status='RETURNED', pc=B + 0x87848)
    assert request['status'] == 'completed' and request['old_accesses_complete'] is True
    assert p.token['epoch'] == epoch + 1 and p.backing.integer(B + 0xa53f8) == 0x100
    # The original publisher's MOV and LDSETL, using the same backing/domain.
    s['x'][19] = B + 0xa53f8
    startup.execute(r, p.token, 0x76338, return_pc=B + 0x76340)
    assert p.backing.integer(B + 0xa53f8) == 0x4100
    dsb = next(e for e in p.domain.events if e['kind'] == 'startup-completed-barrier' and e['pc'] == B + 0x87840)
    isb = next(e for e in p.domain.events if e['kind'] == 'startup-context-synchronized')
    release = next(e for e in arch.events if e['kind'] == 'startup-ldsetl-release')
    assert completion['sequence'] < dsb['sequence'] < isb['sequence'] < release['sequence']
    result = dict(result='PASS', new_cases=1, uid=os.getuid(), gid=os.getgid(),
        case='initial-invalid-matching-XS1-without-originating-request', initial_inventory=initial_inventory,
        pending_stop=stopped, resumed=resumed, final_pc=hex(s['pc']),
        shared_before='0x100', shared_after='0x4100', request=request,
        completion_input=completion, dsb=dsb, isb=isb, release=release,
        scope='explicit experimental finite inventory; actual DSB/ISB/publisher target fragments',
        ordered_events=p.domain.events)
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=1, pending_stop=stopped,
                         shared_after=result['shared_after'], output=str(output))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    args = parser.parse_args()
    api = adapter.load_artifacts(args.artifact_root)
    output = Path(__file__).resolve().parents[2] / 'runs/sptm-startup-old-xs1-regression' / datetime.now(
        timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output.mkdir(parents=True)
    try: run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
