"""New SPSel/save-switch/live-SP and actual successor cases only."""
import argparse
import copy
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
    # Reuse the live execution constructor, not caller_checks.run/its old cases.
    p = prepare_owner_return(api)
    B, s, arch, route = p.B, p.state, p.bank_arch, p.route
    checkpoint_stop = p.stop(lambda: caller.resume_60324(route, p.token))
    assert checkpoint_stop == dict(pc=hex(B + 0x60274), reason='NEED_EXPLICIT_SPSEL_AND_STACK_BANKS')
    held_sp = s['sp']; nzcv_before = s['nzcv']; q_before = list(s['q'])
    prior_counts = (len(p.finite.requests), sum(e['kind'] == 'pstate-daifset' for e in p.domain.events),
                    sum(e['kind'] == 'context-synchronized' for e in p.domain.events))
    refusals = []
    def reject(label, reason):
        held = copy.deepcopy(s); stack = copy.deepcopy(arch.stack_context)
        memory_writes = sum(e[0] == 'write' for e in p.backing.effects)
        stopped = p.stop(lambda: caller.resume_60274(route, p.token))
        assert stopped == dict(pc=hex(B + 0x60274), reason=reason), stopped
        assert s == held and arch.stack_context == stack
        assert sum(e[0] == 'write' for e in p.backing.effects) == memory_writes
        refusals.append(dict(case=label, stop=stopped, no_sp_bank_or_memory_mutation=True))
    reject('missing-stack-inventory', 'NEED_EXPLICIT_SPSEL_AND_STACK_BANKS')
    # The active value binds the already executed checkpoint SP. The alternate
    # bank is an explicit experimental input, not the later MOV SP's result.
    s.update(pstate_sp=0, active_sp_bank='SP_EL0', sp_world_bank=p.context['bank'])
    inventory = dict(complete=True, current_el=1, guarded=True, world_bank=p.context['bank'],
                     pstate_sp=0, sp_banks={'SP_EL0': held_sp, 'SP_EL1': B + 0xc9000})
    arch.stack_context = copy.deepcopy(inventory)
    arch.stack_context['sp_banks']['SP_EL1'] = None
    reject('unknown-incoming-bank', 'NEED_COMPLETE_ALIGNED_CURRENT_WORLD_SP_BANKS')
    arch.stack_context = copy.deepcopy(inventory)
    arch.stack_context['sp_banks']['SP_EL0'] += 16
    reject('unbound-live-outgoing-SP', 'NEED_LIVE_SP_BOUND_TO_SELECTED_BANK')
    arch.stack_context = copy.deepcopy(inventory)
    saved_sp_address = s['x'][8] + 0x18
    actual_saved_sp = p.backing.integer(saved_sp_address)
    nesting = p.backing.integer(s['x'][8] + 0x30)
    assert nesting == 0  # Existing checkpoint backing, never rewritten here.
    restored_fp_address = s['x'][8] + 0x78 + 0x90
    actual_fp = p.backing.integer(restored_fp_address)
    final = caller.resume_60274(route, p.token)
    assert final == dict(status='NEXT_ARCH_OPERATION', pc=B + 0x8e918,
                         word=0xd503237f, operation='PACIBSP'), final
    switch = [e for e in arch.caller_events if e['kind'] == 'pstate-spsel']
    moves = [e for e in arch.caller_events if e['kind'] == 'live-sp-write']
    assert len(switch) == len(moves) == 1
    assert switch[0]['saved_live_sp'] == held_sp and switch[0]['loaded_sp'] == B + 0xc9000
    assert moves[0]['before'] == B + 0xc9000 and moves[0]['after'] == actual_saved_sp
    assert switch[0]['sequence'] < moves[0]['sequence']
    assert s['pstate_sp'] == arch.stack_context['pstate_sp'] == 1 and s['active_sp_bank'] == 'SP_EL1'
    assert arch.stack_context['sp_banks'] == {'SP_EL0': held_sp, 'SP_EL1': actual_saved_sp}
    assert s['sp'] == actual_saved_sp and s['x'][29] == actual_fp
    assert s['x'][0:2] == [5, 0] and s['x'][30] == B + 0x602c0
    assert s['x'][10] == (nesting - 1) & caller.M and s['nzcv'] == 0xa and s['q'] == q_before
    assert p.backing.integer(B + 0xb8418) == 0  # Actual 602ac store.
    assert not any(e[:2] == ['SYNTHETIC_PAC', hex(B + 0x8e918)] for e in p.prior.effects)
    assert prior_counts == (len(p.finite.requests), sum(e['kind'] == 'pstate-daifset' for e in p.domain.events),
                            sum(e['kind'] == 'context-synchronized' for e in p.domain.events))
    fetches = [e for e in p.domain.events if e['kind'] == 'compiled-fetch-admitted' and
               e['sequence'] >= switch[0]['sequence']]
    assert fetches[-1]['pc'] == B + 0x8e918 and all(e['epoch'] == p.token['epoch'] for e in fetches)
    result = dict(result='PASS', new_cases=2, uid=os.getuid(), gid=os.getgid(),
                  checkpoint_stop=checkpoint_stop, final_boundary=dict(final, pc=hex(final['pc'])),
                  refusals=refusals, stack_inventory_before=inventory, stack_inventory_after=arch.stack_context,
                  source=dict(saved_sp_address=hex(saved_sp_address), saved_sp=hex(actual_saved_sp),
                              nesting=nesting, frame_fp_address=hex(restored_fp_address), frame_fp=hex(actual_fp)),
                  state_after=dict(pc=hex(s['pc']), sp=hex(s['sp']), x=s['x'], nzcv=s['nzcv'],
                                   pstate_sp=s['pstate_sp'], active_sp_bank=s['active_sp_bank']),
                  switch=switch[0], live_sp_write=moves[0], fetch_admissions=fetches,
                  ordered_events=p.domain.events, memory_effects=p.backing.effects,
                  next_dispatcher_pac_executed=False,
                  inputs='explicit current EL1/guarded/PSTATE.SP and both SP banks; target runtime inputs remain unknown',
                  reused_evidence='runs/sptm-caller/20261209T214825.397036Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=2, final_boundary=result['final_boundary'],
                          saved_outgoing_sp=hex(held_sp), switched_sp=hex(switch[0]['loaded_sp']),
                          loaded_actual_sp=hex(actual_saved_sp), output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try: api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc: parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-spsel' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try: run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
