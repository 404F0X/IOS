"""Compare table journals once, including all intermediate reads and paths."""
import argparse
from collections import deque
from pathlib import Path

from sptm_entry_slot_tables_check import OUTPUT, Q, LAYOUT, commit, load, save
from sptm_main_page_inventory import account


STREAM_KEYS = ('accesses', 'translated_accesses', 'architecture_events')


def memory_runs(spans):
    """Ignore only allocation chunk boundaries; preserve gaps and addresses."""
    runs = []
    for span in spans:
        start = span['address']
        data = bytes.fromhex(span['data'])
        if runs:
            end = runs[-1][0] + len(runs[-1][1])
            assert start >= end
            if start == end:
                runs[-1][1].extend(data)
                continue
        runs.append((start, bytearray(data)))
    return runs


def events(target, phase, index):
    rows = iter(target['architecture_events'])
    for row in rows:
        if row['kind'] == 11:
            if not row['known']:
                # This is the failed barrier probe just before the first
                # commit continuation, which retires the same instruction.
                assert phase == 'tables' and row['pc'] == target['stop']
                assert target['strict'] == [[3, row['pc'], row['operand'], 0]]
                continue
            if 'value' in row:
                # Historical scratch-variable duplication in the old logger.
                assert next(rows) == row, (phase, index)
                row = dict(row)
                del row['value']
        yield row


def compare_stream(out, co, own):
    chunks = iter(own['stream']['chunks'])
    buffers = {key: deque() for key in STREAM_KEYS}
    counts = {key: 0 for key in STREAM_KEYS}
    new_words = reused = 0
    executed = []

    def refill():
        chunk = next(chunks, None)
        assert chunk is not None, ('short C stream', counts)
        data = load(co / 'stream' / chunk['file'])
        assert not data['calls'] and not data['strict'] and not data['errors']
        for key in STREAM_KEYS:
            assert len(data[key]) == chunk['counts'][key]
            buffers[key].extend(data[key])

    for phase in ('tables', 'commit'):
        for item in load(out / phase / 'segments.json'):
            target = load(Q / item['source'])
            assert not target['pending']
            if item['changed']:
                new_words += item['words']
                executed.append(dict(phase=phase, index=item['index'], cause=item['changed']))
            else:
                reused += item['words']
            for key in STREAM_KEYS:
                values = events(target, phase, item['index']) if key == 'architecture_events' else target[key]
                for original in values:
                    if not buffers[key]:
                        refill()
                    reference = buffers[key].popleft()
                    if original != reference:
                        diff = dict(key=key, index=counts[key], original=original, reference=reference,
                                    phase=phase, segment=item['index'])
                        save(co / 'stream-difference.json', diff)
                        raise ValueError(diff)
                    counts[key] += 1
            del target
        if phase == 'tables':
            assert counts == {k: own['first_DMB_predecessor']['counts'][k] for k in STREAM_KEYS}
        print(phase, counts, flush=True)
    assert next(chunks, None) is None and not any(buffers.values())
    assert counts == {key: own['stream']['totals'][key] for key in STREAM_KEYS}
    return dict(counts=counts, new_table_words=new_words, reused_table_words=reused,
                executed_segments=executed)


def compare(out, co):
    case = load(out / 'input.json.gz')
    inventory = load(co / 'inventory-checks.json')
    assert inventory['status'] == 'PASS_PHYSICAL_SLOT_INVENTORY'
    root = load(co / 'C.json.gz')
    assert not root['original_state_imported'] and not root['old_C_producers_reexecuted']
    own = commit.find(root)
    assert not own['C_imports_target_state'] and own['producer_arrays_retained_at_their_original_lengths']
    result = own['result']
    assert not result['status'] and result['processed'] == 22 and not result['returned']
    assert result['stop'] == commit.fixups.base(case) + 0x89094
    for phase, snapshot in [('tables', own['first_DMB_predecessor']), ('commit', own)]:
        original = load(out / (phase + '-checkpoint.json.gz'))
        assert memory_runs(original['overlays']) == memory_runs(snapshot['overlays']), phase
        assert original['standard_pauth_keys'] == snapshot['standard_pauth_keys'], phase
    assert not original['strict'] and not original['pending'] and not original['status']
    assert original['stop'] == result['stop']
    cpu = own['final_state']
    frame = original['frame']
    assert all(cpu['x'][i] == frame['x'][i] for i in range(31) if cpu['known_mask'] >> i & 1)
    for key in ('sp', 'nzcv'):
        assert cpu[key + '_known'] and cpu[key] == frame[key]
    final = load(out / 'commit/segments.json')[-1]
    counters = final['counters']
    assert counters == own['barrier_completion']
    assert counters['order_epoch'] == counters['fetch_epoch'] == result['commit_calls']
    products = load(co / 'descriptor-products.json')
    producer = load(LAYOUT.parent / 'analysis-tree-original.json')['producer']
    pages = account(inventory, products, producer, case['fields']['phys_base'],
                    out / 'inventory-checkpoint.json.gz', out / 'tables-checkpoint.json.gz',
                    out / 'commit-checkpoint.json.gz')
    assert not pages['duplicates'] and pages['distinct_descriptor_pages'] == 16375
    assert len(pages['loader_slot_owners']) == 1
    assert pages['loader_slot_owners'][0]['name'] == 'BootArgs'
    assert pages['distinct_mapped_pages'] == pages['leaf_slots'] == result['pages_requested']
    save(co / 'page-inventory.json', pages)
    proof = compare_stream(out, co, own)
    row = dict(status='PASS_PHYSICAL_SLOT_TABLES', **proof, stop=hex(result['stop']),
               reserve_calls=own['reserve']['reserve_calls'], commit_calls=result['commit_calls'],
               distinct_mapped_pages=pages['distinct_mapped_pages'], counters=counters,
               known_mask=hex(cpu['known_mask']), physical_entry_connected=True,
               mutable_physical_bytes=sum(len(s['data']) // 2 for s in original['overlays']),
               software_barrier_domain=case['leaf_commit_barrier_domain'], native_boot_admission=False)
    save(co / 'checks.json', row)
    print(row, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=OUTPUT)
    parser.add_argument('--reference-name', default='C-v1')
    args = parser.parse_args()
    compare(args.output, args.output / args.reference_name)
