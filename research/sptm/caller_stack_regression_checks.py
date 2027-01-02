"""Regression: prebound stack bank through caller tail and one SPSel commit."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import traceback
if __package__:
    from . import adapter, caller_after_owner as caller
    from .caller_checks import prepare_owner_return
else:
    import adapter, caller_after_owner as caller
    from caller_checks import prepare_owner_return


def run(api, output):
    p = prepare_owner_return(api)
    B, s, route, arch = p.B, p.state, p.route, p.bank_arch
    incoming_sp = s['sp']; postindex_sp = incoming_sp + 16
    s.update(pstate_sp=0, active_sp_bank='SP_EL0', sp_world_bank=p.context['bank'])
    arch.stack_context = dict(complete=True, current_el=1, guarded=True, world_bank=p.context['bank'],
                             pstate_sp=0, sp_banks={'SP_EL0': incoming_sp, 'SP_EL1': B + 0xc9000})
    memory_read = p.backing.read
    fault = dict(enabled=True, attempts=0)
    saved_sp_address = p.context['cpu_data_pointer'] + 0x428
    def read(pc, address, width):
        if pc == B + 0x60278 and address == saved_sp_address:
            fault['attempts'] += 1
            if fault['enabled']:
                raise OSError('explicit successor read fault after SPSel')
        return memory_read(pc, address, width)
    p.backing.read = read
    counts = (len(p.finite.requests), sum(e['kind'] == 'context-synchronized' for e in p.domain.events))
    try:
        caller.resume_60324(route, p.token)
        raise AssertionError('caller returned before executing the SPSel successor read')
    except OSError as exc:
        assert str(exc) == 'explicit successor read fault after SPSel'
    assert fault['attempts'] == 1 and s['pc'] == B + 0x60278
    switches = [e for e in arch.caller_events if e['kind'] == 'pstate-spsel']
    writes = [e for e in arch.caller_events if e['kind'] == 'live-sp-write']
    assert len(switches) == 1 and [e['pc'] for e in writes] == [B + 0x60344, B + 0x60348]
    assert writes[-1]['before'] == incoming_sp and writes[-1]['after'] == postindex_sp
    assert switches[0]['saved_live_sp'] == postindex_sp
    assert writes[-1]['sequence'] < switches[0]['sequence']
    assert arch.stack_context['sp_banks']['SP_EL0'] == postindex_sp
    assert s['sp'] == B + 0xc9000 and s['pstate_sp'] == 1
    held_switch_count = len(switches)
    fault['enabled'] = False  # Explicit caller resolution of the read fault.
    final = caller.resume_60278(route, p.token)
    assert final == dict(status='NEXT_ARCH_OPERATION', pc=B + 0x8e918,
                         word=0xd503237f, operation='PACIBSP')
    assert len([e for e in arch.caller_events if e['kind'] == 'pstate-spsel']) == held_switch_count == 1
    assert fault['attempts'] == 2 and s['sp'] == p.backing.integer(saved_sp_address)
    assert arch.stack_context['sp_banks']['SP_EL1'] == s['sp']
    assert counts == (len(p.finite.requests), sum(e['kind'] == 'context-synchronized' for e in p.domain.events))
    result = dict(result='PASS', new_cases=1, uid=os.getuid(), gid=os.getgid(),
                  case='prebound-caller-SP-postindex-and-single-SPSel-successor-resume',
                  input_sp=hex(incoming_sp), postindex_sp=hex(postindex_sp),
                  fault_pc=hex(B + 0x60278), switch_count=held_switch_count,
                  final_boundary=dict(final, pc=hex(final['pc'])),
                  stack_after=arch.stack_context, caller_events=arch.caller_events,
                  ordered_events=p.domain.events, memory_effects=p.backing.effects,
                  reused_evidence='runs/sptm-spsel/20261209T215323.610151Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=1, regression_findings=2, switch_count=held_switch_count,
                          fault_pc=result['fault_pc'], final_boundary=result['final_boundary'],
                          output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try: api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc: parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-caller-stack-regression' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try: run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
