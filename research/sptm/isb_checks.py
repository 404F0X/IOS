"""New explicit ISB context/fetch admission and actual owner-successor cases."""
import argparse
import ast
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import resource
import traceback
if __package__:
    from . import adapter
    from .tlbi_checks import architecture_inputs
else:
    import adapter
    from tlbi_checks import architecture_inputs


def run(api, output):
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2,) * 2)
    B = api.B; sync = api.isb_sync; Stop = api.base.base.base.Stop
    source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [n for n in ast.parse(source.read_text()).body
                   if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    ns = dict(B=B, IMAGE=api.monitors / 'sptm-interface-r26/normal-before.bin', adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), ns)
    backing, provider, state, _ = ns['fixture'](ns['Memory'])
    frame = backing.integer(B + 0x594e0); backing.seed(frame + 2, 0, 1)
    state['x'][:4] = [0x200000, 0, api.callbacks.KIND, 3]
    state['x'][30] = B + 0x60324; state['pc'] = B + 0x8f7a8
    domain = api.ordered_memory.SerialOrderDomain(backing, name='explicit-isb-context-domain')
    bus = api.ordered_memory.OrderedMemory(backing, domain, actor='owner')
    memory = api.ordered_arch.CompletionMemory(bus, completion_contract='synchronous-return')
    context, entries, accesses = architecture_inputs('retain', True)
    finite = api.tlbi_va.FiniteTLBIArch(provider, memory, state, context=context, entries=entries, accesses=accesses)
    prior = api.ordered_arch.OrderedArch(finite, memory, state)
    nxs = api.dsb_nxs.NXSArch(prior, finite, memory, state, scope_inventory=dict(
        complete=True, ordinary_accesses='same-CompletionMemory-synchronous-return',
        tlbi_requests='same-finite-provider-complete', other_async_operations=[]))
    pipeline = dict(epoch=0, prefetched=[dict(pc=B + 0x86c10, epoch=0, code_image=sync.IMAGE)],
                    visible_frontier=dict(pte_sequence=0, tlbi_ids=[], dsb_sequence=0))
    arch = sync.ISBArch(nxs, nxs, memory, state, inventory=None, pipeline=pipeline)
    route = api.Route(memory, arch, state)
    assert route.s is state and route.m.backing is backing
    assert backing.integer(api.callbacks.SLOT) == api.callbacks.ENTRY
    def stop(call):
        try:
            call(); raise AssertionError('required input/boundary passed')
        except Stop as exc:
            state['pc'] = exc.pc
            return dict(pc=hex(exc.pc), reason=exc.why)
    first = stop(route.owner_8f7a8)
    assert first == dict(pc=hex(sync.PC), reason='NEED_COMPLETE_ISB_CONTEXT_INVENTORY')
    held = copy.deepcopy(state); held_pipeline = copy.deepcopy(pipeline)
    assert pipeline['epoch'] == 0 and len(pipeline['prefetched']) == 1
    assert not any(e['kind'] == 'context-synchronized' for e in domain.events)
    before_pte_writes = sum(e[0] == 'write' and e[1] == hex(B + 0x86b08) for e in backing.effects)
    before_tlbi_issues = sum(e['kind'] == 'tlbi-issued' for e in domain.events)
    probes = []
    try:
        arch.admit_compiled_fetch(B + 0x86c10, dict(epoch=0), state)
        raise AssertionError('unsynchronized fetch admitted')
    except sync.ISBError as exc:
        assert str(exc) == 'NEED_CONTEXT_SYNC_BEFORE_COMPILED_FETCH'
        probes.append(dict(case='fetch-before-sync', reason=str(exc)))
    inventory = dict(complete=True, translation_context=copy.deepcopy(context), other_context_changes=[],
                     code_image=sync.IMAGE, compiled_dispatch=sync.DISPATCH, brbe_enabled=False)
    arch.inventory = dict(inventory, brbe_enabled=True)
    try:
        arch.barrier(sync.PC, 'ISB', state)
        raise AssertionError('unmodelled BRBE side effect passed')
    except sync.ISBError as exc:
        assert str(exc) == 'UNSUPPORTED_ISB_CONTEXT_CHANGES_OR_BRBE'
        probes.append(dict(case='unmodelled-BRBE', reason=str(exc)))
    assert state == held and pipeline == held_pipeline
    arch.inventory = inventory
    final = stop(lambda: sync.resume_86c0c(route, api.owner_successor))
    assert final == dict(pc=hex(B + 0x8fbd0), reason='NEED_RELEASE_STORE_AUTHORITY: STLRH'), final
    assert pipeline['epoch'] == 1 and pipeline['prefetched'] == []
    assert pipeline['visible_frontier']['tlbi_ids'] == [1]
    contexts = [e for e in domain.events if e['kind'] == 'context-synchronized']
    fetches = [e for e in domain.events if e['kind'] == 'compiled-fetch-admitted']
    assert len(contexts) == 1 and contexts[0]['before_epoch'] == 0 and contexts[0]['epoch'] == 1
    assert any(e['pc'] == B + 0x86c10 for e in fetches) and any(e['pc'] == B + 0x8fbd0 for e in fetches)
    assert all(e['epoch'] == 1 and e['sequence'] > contexts[0]['sequence'] for e in fetches)
    assert any(e == ['SYNTHETIC_PAC', hex(B + 0x86c3c), 'RETAB'] for e in provider.effects)
    assert backing.integer(frame + 2, 1) == api.callbacks.KIND
    assert backing.integer(frame, 2) == 1  # STLRH release has not executed.
    assert all(b == 0 for b in backing.data[0xa8000:0xac000])
    assert sum(e[0] == 'write' and e[1] == hex(B + 0x86b08) for e in backing.effects) == before_pte_writes == 1
    assert sum(e['kind'] == 'tlbi-issued' for e in domain.events) == before_tlbi_issues == 1
    requests = copy.deepcopy(finite.requests)
    before = copy.deepcopy(state); before_pipeline = copy.deepcopy(pipeline)
    bound_inventory = copy.deepcopy(arch.inventory)
    arch.inventory['compiled_dispatch'] = 'unknown-dispatch'
    try:
        arch.admit_compiled_fetch(B + 0x8fbd0,
                                 dict(epoch=1, code_image=sync.IMAGE, compiled_dispatch=sync.DISPATCH), state)
        raise AssertionError('changed instruction context admitted')
    except sync.ISBError as exc:
        assert str(exc) == 'NEED_RESYNCHRONIZED_COMPILED_CONTEXT'
        probes.append(dict(case='changed-instruction-context', reason=str(exc)))
    arch.inventory = bound_inventory
    try:
        arch.admit_compiled_fetch(B + 0x8fbd0,
                                 dict(epoch=0, code_image=sync.IMAGE, compiled_dispatch=sync.DISPATCH), state)
        raise AssertionError('stale fetch epoch admitted')
    except sync.ISBError as exc:
        assert str(exc) == 'NEED_CURRENT_COMPILED_FETCH_EPOCH'
        probes.append(dict(case='stale-fetch-token', reason=str(exc)))
    assert state == before and pipeline == before_pipeline and finite.requests == requests
    result = dict(result='PASS', new_cases=2, uid=os.getuid(), gid=os.getgid(), cases=[
        dict(case='missing-context-stop-then-same-frame-sync-owner-successor', initial_stop=first, final_stop=final,
             before_pipeline=held_pipeline, after_pipeline=pipeline, context_inventory=inventory,
             synchronized=contexts[0], requests=finite.requests,
             same_frame_and_backing=True, no_pte_or_tlbi_prefix_reexecution=True,
             compiled_fetch_admissions=fetches, memory_effects=backing.effects,
             architecture=provider.effects, trace=route.trace, ordered_events=domain.events),
        dict(case='context-and-fetch-admission-refusals', probes=probes, no_architectural_progress=True)],
        runtime='explicit pipeline/code/context inventory and finite TLBI plus existing PAC/CAS fixtures',
        reused_evidence='runs/sptm-nxs/20261209T205233.153916Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=2, initial_stop=first, final_stop=final,
                          fetch_epoch=pipeline['epoch'], fetch_admissions=len(fetches),
                          output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try: api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc: parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-isb' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try: run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
