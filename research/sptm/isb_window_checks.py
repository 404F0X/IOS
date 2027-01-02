"""Direct regression for repeated PTE/TLBI/DSB/ISB publication windows."""
import argparse
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import traceback
if __package__:
    from . import adapter, dsb_nxs, isb_sync, ordered_arch, ordered_memory, tlbi_va
    from .tlbi_checks import OPERAND, architecture_inputs
else:
    import adapter, dsb_nxs, isb_sync, ordered_arch, ordered_memory, tlbi_va
    from tlbi_checks import OPERAND, architecture_inputs


def run(output):
    B = isb_sync.B

    class Backing:
        def __init__(self): self.values = {}
        def write(self, pc, address, value): self.values[address] = bytes(value)

    backing = Backing()
    domain = ordered_memory.SerialOrderDomain(backing, name='isb-two-window-regression')
    memory = ordered_arch.CompletionMemory(
        ordered_memory.OrderedMemory(backing, domain, actor='owner'),
        completion_contract='synchronous-return')
    state = dict(pc=isb_sync.PC, x=[0] * 31)
    context, entries, accesses = architecture_inputs('retain', True)
    finite = tlbi_va.FiniteTLBIArch(object(), memory, state,
                                   context=context, entries=entries, accesses=accesses)
    nxs = dsb_nxs.NXSArch(finite, finite, memory, state, scope_inventory=dict(
        complete=True, ordinary_accesses='same-CompletionMemory-synchronous-return',
        tlbi_requests='same-finite-provider-complete', other_async_operations=[]))
    pipeline = dict(epoch=0, prefetched=[],
                    visible_frontier=dict(pte_sequence=0, tlbi_ids=[], dsb_sequence=0))
    sync = isb_sync.ISBArch(nxs, nxs, memory, state, inventory=dict(
        complete=True, translation_context=copy.deepcopy(context), other_context_changes=[],
        code_image=isb_sync.IMAGE, compiled_dispatch=isb_sync.DISPATCH, brbe_enabled=False),
        pipeline=pipeline)

    def issue(operand):
        state['x'][9] = operand
        return finite.system_instruction(tlbi_va.PC, adapter.system_instruction(tlbi_va.WORD, state), state)

    def dsb(): nxs.barrier(dsb_nxs.PC, dsb_nxs.OPERATION, state)

    refusals = []
    def reject(case, call, reason):
        before = copy.deepcopy((state, pipeline, finite.requests))
        try:
            call()
            raise AssertionError(case + ' was admitted')
        except isb_sync.ISBError as exc:
            assert str(exc) == reason, str(exc)
            refusals.append(dict(case=case, reason=str(exc)))
        assert (state, pipeline, finite.requests) == before

    memory.write(B + 0x86b08, B + 0x1000, (1).to_bytes(8, 'little'))
    issue(OPERAND)
    dsb()
    first = sync.barrier(isb_sync.PC, 'ISB', state)
    sync.admit_compiled_fetch(B + 0x86c10, first, state)
    first_frontier = copy.deepcopy(pipeline['visible_frontier'])
    assert first_frontier['tlbi_ids'] == [1] and first['epoch'] == 1

    # A new PTE plus a new DSB cannot reuse an issue preceding that PTE.
    memory.write(B + 0x86b08, B + 0x1000, (2).to_bytes(8, 'little'))
    second_pte = domain.events[-1]['sequence']
    dsb()
    frontier_error = 'NEED_COMPLETED_ISB_PTE_TLBI_DSB_FRONTIER'
    reject('second-PTE-without-second-TLBI', lambda: sync.barrier(isb_sync.PC, 'ISB', state), frontier_error)
    reject('fetch-after-uncovered-second-PTE',
           lambda: sync.admit_compiled_fetch(B + 0x86c10, first, state), frontier_error)
    assert pipeline['epoch'] == 1 and pipeline['visible_frontier'] == first_frontier

    # A different in-inventory 16K leaf supplies a real second invalidation;
    # no invalidated valid bit is reset to manufacture a repeated request.
    issue(OPERAND + 4)
    reject('second-TLBI-after-last-DSB', lambda: sync.barrier(isb_sync.PC, 'ISB', state), frontier_error)
    dsb()
    second = sync.barrier(isb_sync.PC, 'ISB', state)
    second_frontier = copy.deepcopy(pipeline['visible_frontier'])
    assert second['epoch'] == 2 and second_frontier['tlbi_ids'] == [2]
    assert second_frontier['pte_sequence'] == second_pte > first_frontier['dsb_sequence']
    assert domain.events[-2]['request_ids'] == [1, 2]  # DSB coverage remains cumulative.
    sync.admit_compiled_fetch(B + 0x86c10, second, state)
    reject('first-round-token-after-second-sync',
           lambda: sync.admit_compiled_fetch(B + 0x86c10, first, state),
           'NEED_CURRENT_COMPILED_FETCH_EPOCH')
    contexts = [e for e in domain.events if e['kind'] == 'context-synchronized']
    fetches = [e for e in domain.events if e['kind'] == 'compiled-fetch-admitted']
    assert [e['epoch'] for e in contexts] == [1, 2]
    assert [e['epoch'] for e in fetches] == [1, 2]
    result = dict(result='PASS', new_cases=1, uid=os.getuid(),
                  case='two-publication-windows-with-stale-token-and-uncovered-PTE-refusals',
                  first_frontier=first_frontier, second_frontier=second_frontier,
                  refusals=refusals, requests=finite.requests, ordered_events=domain.events,
                  inputs='explicit finite software architecture state; direct component calls',
                  external_artifacts_required=False)
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=1, epochs=[1, 2],
                          window_request_ids=[[1], [2]], refusals=len(refusals),
                          output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-isb-window' / stamp).resolve()
    output.mkdir(parents=True, exist_ok=False)
    try: run(output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
