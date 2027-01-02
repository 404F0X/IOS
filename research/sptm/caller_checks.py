"""New DAIFSet/caller-tail execution on one authenticated owner state."""
import argparse
import ast
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import resource
import traceback
from types import SimpleNamespace
if __package__:
    from . import adapter, owner_pac, caller_after_owner as caller
    from .owner_pac_checks import lab_config
    from .tlbi_checks import architecture_inputs
else:
    import adapter, owner_pac, caller_after_owner as caller
    from owner_pac_checks import lab_config
    from tlbi_checks import architecture_inputs


def prepare_owner_return(api):
    """Reusable live execution checkpoint; does not run the old check cases."""
    B = api.B; sync = api.isb_sync; Stop = api.base.base.base.Stop
    source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [n for n in ast.parse(source.read_text()).body
                   if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    ns = dict(B=B, IMAGE=api.monitors / 'sptm-interface-r26/normal-before.bin', adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), ns)
    backing, prior, state, _ = ns['fixture'](ns['Memory'])
    frame = backing.integer(B + 0x594e0); backing.seed(frame + 2, 0, 1)
    state.update(current_el=1, guarded=True, pstate_bank='experiment-guarded-EL1', daif=0x80)
    state['x'][30] = B + 0x6026c
    initial = copy.deepcopy(state)
    domain = api.ordered_memory.SerialOrderDomain(backing, name='same-owner-caller-DAIF-domain')
    memory = api.ordered_arch.CompletionMemory(api.ordered_memory.OrderedMemory(backing, domain, actor='owner'),
                                               completion_contract='synchronous-return')
    owner_arch = owner_pac.OwnerPACArch(prior, memory, state, config=lab_config())
    context = dict(complete=True, current_el=1, guarded=True, bank='experiment-guarded-EL1',
                   banks={'experiment-guarded-EL1': dict(el=1, guarded=True, daif=0x80),
                          'other-experiment-bank': dict(el=1, guarded=False, daif=0x40)},
                   cpu_data_pointer=B + 0xb8000, cpu_data_bank='experiment-guarded-EL1')
    bank_arch = caller.CallerArch(owner_arch, memory, state, config=lab_config(), context=context)
    translation, entries, accesses = architecture_inputs('retain', True)
    finite = api.tlbi_va.FiniteTLBIArch(bank_arch, memory, state,
                                      context=translation, entries=entries, accesses=accesses)
    ordered = api.ordered_arch.OrderedArch(finite, memory, state)
    nxs = api.dsb_nxs.NXSArch(ordered, finite, memory, state, scope_inventory=dict(
        complete=True, ordinary_accesses='same-CompletionMemory-synchronous-return',
        tlbi_requests='same-finite-provider-complete', other_async_operations=[]))
    pipeline = dict(epoch=0, prefetched=[], visible_frontier=dict(pte_sequence=0, tlbi_ids=[], dsb_sequence=0))
    arch = sync.ISBArch(nxs, nxs, memory, state, inventory=None, pipeline=pipeline)
    route = api.Route(memory, arch, state)
    # Genuine producer fragment for the caller's signed frame; the intervening
    # argument-load/DAIF preparation remains an explicit call-entry boundary.
    caller.prepare_bank_frame(route)
    bank_sp = state['sp']; signed_bank_lr = backing.integer(bank_sp + 8)
    assert bank_sp == initial['sp'] - 16 and state['x'][29] == bank_sp
    state['x'][:4] = [0x200000, 0, api.callbacks.KIND, 3]
    state['x'][11] = owner_pac.SIGN
    route.a.authenticate_call(B + 0x60320, owner_pac.SIGN, 0, state)
    def stop(call):
        try:
            call(); raise AssertionError('expected dependency stop')
        except (Stop, owner_pac.OwnerPACError) as exc:
            state['pc'] = exc.pc
            return dict(pc=hex(exc.pc), reason=exc.why)
    assert stop(lambda: route.invoke(0x60320, owner_pac.SIGN, 0x60324)) == dict(
        pc=hex(sync.PC), reason='NEED_COMPLETE_ISB_CONTEXT_INVENTORY')
    arch.inventory = dict(complete=True, translation_context=copy.deepcopy(translation), other_context_changes=[],
                          code_image=sync.IMAGE, compiled_dispatch=sync.DISPATCH, brbe_enabled=False)
    sync.resume_86c0c(route, api.owner_successor)
    assert state['pc'] == B + 0x60324 and state['sp'] == state['x'][29] == bank_sp
    assert len([e for e in owner_arch.events if e['kind'] == 'owner-pac-authenticated']) == 1
    token = dict(epoch=pipeline['epoch'], code_image=sync.IMAGE, compiled_dispatch=sync.DISPATCH)
    return SimpleNamespace(**locals())


def run(api, output):
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    p = prepare_owner_return(api)
    B, route, state, context, token = p.B, p.route, p.state, p.context, p.token
    bank_arch, backing, domain, stop = p.bank_arch, p.backing, p.domain, p.stop
    finite, initial, signed_bank_lr, bank_sp = p.finite, p.initial, p.signed_bank_lr, p.bank_sp
    frame, prior, owner_arch = p.frame, p.prior, p.owner_arch
    held = copy.deepcopy(state); held_banks = copy.deepcopy(context['banks'])
    prefix_counts = (len(finite.requests), sum(e['kind'] == 'context-synchronized' for e in domain.events))
    bank_arch.context = None
    missing = stop(lambda: caller.resume_60324(route, token))
    assert missing == dict(pc=hex(B + 0x60324), reason='NEED_EXPLICIT_CALLER_EXECUTION_CONTEXT')
    assert state == held and context['banks'] == held_banks
    bank_arch.context = dict(context, bank='other-experiment-bank')
    wrong = stop(lambda: caller.resume_60324(route, token))
    assert wrong == dict(pc=hex(B + 0x60324), reason='NEED_MATCHING_CALLER_DAIF_BANK_VALUE')
    assert state == held and context['banks'] == held_banks and not bank_arch.caller_events
    bank_arch.context = context
    before_results = list(state['x'][:8]); nzcv = state['nzcv']; q = list(state['q'])
    final = stop(lambda: caller.resume_60324(route, token))
    assert final == dict(pc=hex(B + 0x60274), reason='NEED_EXPLICIT_SPSEL_AND_STACK_BANKS'), final
    assert state['daif'] == context['banks'][context['bank']]['daif'] == 0x3c0
    assert context['banks']['other-experiment-bank']['daif'] == 0x40
    assert [backing.integer(B + 0xb8448 + 8 * i) for i in range(8)] == before_results
    assert state['sp'] == initial['sp'] and state['x'][29] == initial['x'][29]
    assert state['x'][30] == signed_bank_lr and state['x'][8] == B + 0xb8410
    assert state['nzcv'] == nzcv and state['q'] == q and backing.integer(frame, 2) == 0
    assert prefix_counts == (len(finite.requests), sum(e['kind'] == 'context-synchronized' for e in domain.events))
    assert len([e for e in bank_arch.events if e['kind'] == 'owner-pac-authenticated']) == 1
    assert len([e for e in bank_arch.caller_events if e['kind'] == 'pstate-daifset']) == 1
    fetches = [e for e in domain.events if e['kind'] == 'compiled-fetch-admitted' and
               e['pc'] in [B + pc for pc in caller.WORDS]]
    assert fetches[-1]['pc'] == B + 0x60274 and all(e['epoch'] == token['epoch'] for e in fetches)
    result = dict(result='PASS', new_cases=2, uid=os.getuid(), gid=os.getgid(), final_stop=final,
                  cases=[dict(case='missing-or-wrong-current-world-bank', stops=[missing, wrong]),
                         dict(case='same-owner-state-DAIF-caller-results-and-authenticated-return',
                              daif_before=held['daif'], daif_after=state['daif'], results=before_results,
                              bank_sp=hex(bank_sp), signed_bank_lr=hex(signed_bank_lr), sp=hex(state['sp']))],
                  context=context, key_material_logged=False, owner_pac_events=owner_arch.events,
                  caller_pac_events=bank_arch.events, caller_events=bank_arch.caller_events,
                  fetch_admissions=fetches, ordered_events=domain.events, memory_effects=backing.effects,
                  previous_architecture_fixture=prior.effects,
                  inputs='EL1 guarded experiment; explicit current-world PSTATE/CPU-data pointer and effective APIB keys',
                  execution_boundary='602cc..602d4 producer; explicit owner call-entry inputs at60320; then owner and actual caller tail',
                  reused_evidence='runs/sptm-owner-pac/20261209T212800.665835Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=2, daif_before=held['daif'], daif_after=state['daif'],
                          final_stop=final, output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try: api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc: parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-caller' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try: run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
