"""New DSB ISHNXS pending/resume and scope-inventory input cases only."""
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
    B = api.B; nxs = api.dsb_nxs; Stop = api.base.base.base.Stop
    source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [node for node in ast.parse(source.read_text()).body
                   if isinstance(node, (ast.ClassDef, ast.FunctionDef))
                   and node.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    ns = dict(B=B, IMAGE=api.monitors / 'sptm-interface-r26/normal-before.bin', adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), ns)
    backing, provider, state, _ = ns['fixture'](ns['Memory'])
    frame = backing.integer(B + 0x594e0); backing.seed(frame + 2, 0, 1)
    state['x'][:4] = [0x200000, 0, api.callbacks.KIND, 3]
    state['x'][30] = B + 0x60324; state['pc'] = B + 0x8f7a8
    domain = api.ordered_memory.SerialOrderDomain(backing, name='explicit-nxs-resume-domain')
    bus = api.ordered_memory.OrderedMemory(backing, domain, actor='owner')
    memory = api.ordered_arch.CompletionMemory(bus, completion_contract='synchronous-return')
    context, entries, accesses = architecture_inputs('retain', False)
    finite = api.tlbi_va.FiniteTLBIArch(provider, memory, state,
                                      context=context, entries=entries, accesses=accesses)
    preceding_arch = api.ordered_arch.OrderedArch(finite, memory, state)
    inventory = dict(complete=True, ordinary_accesses='same-CompletionMemory-synchronous-return',
                     tlbi_requests='same-finite-provider-complete', other_async_operations=[])
    arch = nxs.NXSArch(preceding_arch, finite, memory, state, scope_inventory=inventory)
    route = api.Route(memory, arch, state)
    assert route.s is state and route.m.backing is backing
    assert backing.integer(api.callbacks.SLOT) == api.callbacks.ENTRY
    def stop(call):
        try:
            call(); raise AssertionError('required wait/boundary passed')
        except Stop as exc:
            state['pc'] = exc.pc
            return dict(pc=hex(exc.pc), reason=exc.why)
    initial_stop = stop(route.owner_8f7a8)
    assert initial_stop == dict(pc=hex(nxs.PC), reason='NEED_TLBI_XS0_COMPLETION DSB_ISHNXS')
    assert finite.requests[0]['status'] == 'issued-pending-old-accesses'
    assert accesses[0]['complete'] is False and domain.events[-1]['kind'] == 'barrier-wait'
    assert not any(e['kind'] == 'completed-barrier' and e['pc'] == nxs.PC for e in domain.events)
    assert not any(t.get('pc') == hex(B + 0x86b60) for t in route.trace)
    held_state = copy.deepcopy(state); held_requests = copy.deepcopy(finite.requests)
    held_entries = copy.deepcopy(entries); held_effects = copy.deepcopy(backing.effects)
    held_arch_effects = copy.deepcopy(provider.effects)
    waiting = copy.deepcopy(arch.waits)
    probes = []
    for label, bad_inventory in (
        ('missing-inventory', None),
        ('unmodelled-device-operation', dict(inventory, other_async_operations=[{'kind': 'device-write'}])),
    ):
        before = len(domain.events)
        bad = nxs.NXSArch(preceding_arch, finite, memory, state, scope_inventory=bad_inventory)
        try:
            bad.barrier(nxs.PC, nxs.OPERATION, state)
            raise AssertionError('missing/unmodelled scope passed')
        except nxs.NXSBarrierError as exc:
            reason = str(exc)
        assert state == held_state and finite.requests == held_requests and entries == held_entries
        assert len(domain.events) == before + 1 and domain.events[-1]['kind'] == 'nxs-barrier-fault'
        probes.append(dict(input=label, reason=reason, state_and_requests_preserved=True,
                           event=copy.deepcopy(domain.events[-1])))
    assert probes[0]['reason'] == 'NEED_COMPLETE_NXS_SCOPE_INVENTORY'
    assert probes[1]['reason'] == 'UNSUPPORTED_NXS_ASYNC_OPERATIONS'
    # The only completion producer in this experiment is this explicit caller event.
    with domain.serial_section():
        accesses[0]['complete'] = True
        completion_event = domain._record('caller-completer', 'explicit-old-access-completion',
                                          None, entries[0]['va'], entries[0]['size'], access_id='old-xs0')
    final_stop = stop(lambda: nxs.resume_86b5c(route))
    assert final_stop == dict(pc=hex(B + 0x86c0c),
                             reason='NEED_BARRIER_SCOPE: only 86b38 DSB_ISHST is implemented')
    assert accesses[1]['complete'] is accesses[2]['complete'] is False
    assert finite.requests[0]['status'] == 'completed' and arch.waits[0]['status'] == 'completed'
    assert {k: v for k, v in state.items() if k != 'pc'} == {
        k: v for k, v in held_state.items() if k != 'pc'}
    assert backing.effects == held_effects and provider.effects == held_arch_effects
    assert entries == held_entries
    issued = [e for e in domain.events if e['kind'] == 'tlbi-issued']
    complete = [e for e in domain.events if e['kind'] == 'tlbi-completed']
    barriers = [e for e in domain.events if e['kind'] == 'completed-barrier' and e['pc'] == nxs.PC]
    assert len(issued) == len(complete) == len(barriers) == 1
    assert issued[0]['sequence'] < completion_event['sequence'] < complete[0]['sequence'] < barriers[0]['sequence']
    assert route.trace[-1] == dict(kind='target-branch', pc=hex(B + 0x86b60), target=hex(B + 0x86c0c))
    result = dict(result='PASS', new_cases=2, uid=os.getuid(), gid=os.getgid(), cases=[
        dict(case='same-frame-nxs-wait-explicit-completion-resume', initial_stop=initial_stop,
             waiting=waiting, completion_event=completion_event, final_stop=final_stop,
             same_frame_backing_and_no_prefix_reexecution=True,
             experimental_context=context, scope_inventory=inventory, requests=finite.requests,
             accesses=accesses, entries=entries, ordered_events=domain.events, trace=route.trace),
        dict(case='scope-inventory-refusals-at-held-pc', probes=probes)],
        runtime='explicit finite TLBI/XS/trap state plus existing synchronous backing/PAC/CAS fixtures',
        reused_evidence='runs/sptm-tlbi/20261209T204001.968177Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=2, initial_stop=initial_stop,
                          final_stop=final_stop, output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try:
        api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc:
        parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-nxs' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try:
        run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
