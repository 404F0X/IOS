"""New owner STLRH release and partial-write stop cases only."""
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
    records = []
    for partial in (False, True):
        class ReleaseBacking(ns['Memory']):
            def write(self, pc, address, value):
                if pc == B + 0x8fbd0:
                    self.pre_release = copy.deepcopy(self.state)
                    self.release_input = dict(pc=pc, address=address, width=len(value), value=bytes(value).hex(),
                                              lock_before=self.integer(address, 2))
                    if partial:
                        super().write(pc, address, value[:1])
                        raise OSError('explicit partial-write fault after first byte')
                return super().write(pc, address, value)
        backing, provider, state, _ = ns['fixture'](ReleaseBacking)
        backing.state = state
        frame = backing.integer(B + 0x594e0); backing.seed(frame + 2, 0, 1)
        state['x'][:4] = [0x200000, 0, api.callbacks.KIND, 3]
        state['x'][30] = B + 0x60324; state['pc'] = B + 0x8f7a8
        original = copy.deepcopy(state)
        old_pac = provider.pac
        def pac(pc, same_state, operation):
            if pc == B + 0x8fbec:
                raise api.ordered_arch.OrderedArchError('NEED_OWNER_RETAB_PAC_AUTHORITY')
            return old_pac(pc, same_state, operation)
        provider.pac = pac
        domain = api.ordered_memory.SerialOrderDomain(backing, name='owner-release-partial' if partial else 'owner-release')
        memory = api.ordered_arch.CompletionMemory(
            api.ordered_memory.OrderedMemory(backing, domain, actor='owner'),
            completion_contract='synchronous-return')
        context, entries, accesses = architecture_inputs('retain', True)
        finite = api.tlbi_va.FiniteTLBIArch(provider, memory, state,
                                          context=context, entries=entries, accesses=accesses)
        prior = api.ordered_arch.OrderedArch(finite, memory, state)
        nxs = api.dsb_nxs.NXSArch(prior, finite, memory, state, scope_inventory=dict(
            complete=True, ordinary_accesses='same-CompletionMemory-synchronous-return',
            tlbi_requests='same-finite-provider-complete', other_async_operations=[]))
        pipeline = dict(epoch=0, prefetched=[],
                        visible_frontier=dict(pte_sequence=0, tlbi_ids=[], dsb_sequence=0))
        arch = sync.ISBArch(nxs, nxs, memory, state, inventory=None, pipeline=pipeline)
        route = api.Route(memory, arch, state)
        def stop(call):
            try:
                call(); raise AssertionError('expected target dependency stop')
            except Stop as exc:
                state['pc'] = exc.pc
                return dict(pc=hex(exc.pc), reason=exc.why)
        assert stop(route.owner_8f7a8) == dict(pc=hex(sync.PC), reason='NEED_COMPLETE_ISB_CONTEXT_INVENTORY')
        arch.inventory = dict(complete=True, translation_context=copy.deepcopy(context), other_context_changes=[],
                              code_image=sync.IMAGE, compiled_dispatch=sync.DISPATCH, brbe_enabled=False)
        final = stop(lambda: sync.resume_86c0c(route, api.owner_successor))
        assert backing.release_input == dict(pc=B + 0x8fbd0, address=frame, width=2, value='0000', lock_before=1)
        assert backing.pre_release['x'][19] == frame and route.m is memory and memory.backing is backing
        assert pipeline['epoch'] == 1 and backing.integer(frame + 2, 1) == api.callbacks.KIND
        completed = [e for e in domain.events if e['kind'] == 'completed-release-store']
        attempts = [e for e in domain.events if e['kind'] == 'release-store-attempt']
        assert len(attempts) == 1 and backing.integer(frame, 2) == 0
        if partial:
            assert final == dict(pc=hex(B + 0x8fbd0), reason='NEED_RELEASE_STORE_COMPLETION: OSError'), final
            assert not completed and not memory.pending and len(memory.unresolved) == 1
            assert memory.unresolved[0]['effect'] == 'unresolved-partial-write'
            held = copy.deepcopy(backing.pre_release); held['pc'] = B + 0x8fbd0
            assert state == held
            assert not any(e['kind'] == 'compiled-fetch-admitted' and e['pc'] > B + 0x8fbd0
                           for e in domain.events)
        else:
            assert final == dict(pc=hex(B + 0x8fbec), reason='NEED_OWNER_RETAB_PAC_AUTHORITY'), final
            assert len(completed) == 1 and not memory.pending and not memory.unresolved
            write = next(e for e in domain.events if e['kind'] == 'write' and e['pc'] == B + 0x8fbd0)
            assert attempts[0]['sequence'] < write['sequence'] < completed[0]['sequence']
            assert memory.completed_stores[-1]['pc'] == B + 0x8fbd0
            assert not any(e['kind'] == 'completed-barrier' and e['sequence'] > attempts[0]['sequence']
                           for e in domain.events)
            assert state['sp'] == original['sp'] and state['x'][19:27] == original['x'][19:27]
            assert state['x'][29:31] == original['x'][29:31] and state['x'][30] == B + 0x60324
            fetches = [e['pc'] for e in domain.events if e['kind'] == 'compiled-fetch-admitted']
            assert fetches[-8:] == [B + pc for pc in (0x8fbd0, 0x8fbd4, 0x8fbd8, 0x8fbdc,
                                                      0x8fbe0, 0x8fbe4, 0x8fbe8, 0x8fbec)]
        records.append(dict(case='partial-write-preserves-unresolved-state' if partial else 'release-then-owner-RETAB-dependency',
                            final_stop=final, input=backing.release_input, lock_after=backing.integer(frame, 2),
                            same_frame_and_backing=True, unresolved=memory.unresolved,
                            x=state['x'], sp=state['sp'], epoch=pipeline['epoch'],
                            ordered_events=domain.events, memory_effects=backing.effects,
                            architecture=provider.effects))
    result = dict(result='PASS', new_cases=2, uid=os.getuid(), gid=os.getgid(), cases=records,
                  runtime='explicit finite CPU/TLB/context and existing non-owner PAC fixtures; owner RETAB withheld',
                  reused_evidence='runs/sptm-isb/20261209T210020.549274Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=2, stops=[r['final_stop'] for r in records],
                          output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try: api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc: parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-release' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try: run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
