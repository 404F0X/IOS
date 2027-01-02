"""Carry the corrected mapping through region coalescing and phase publication."""
import argparse
from pathlib import Path
import struct

from sptm_entry_slot_tables_check import OUTPUT, original_parent, commit
from sptm_entry_slot_compare import memory_runs
import sptm_main_source_ordering_check as ordering
from vnode_reference_check import compressed, load, save

regions = ordering.prior
PAGE = 0x4000


def fixture(root):
    case = load(root / 'input.json.gz')
    profile = ordering.fixture()
    for key in ('helper_ranges', 'region_PAuth_known', 'qsort_BLRAA_known',
                'qsort_return_pc', 'switch_atomic_domain', 'ordering_software_domain'):
        case[key] = profile[key]
    return case


def expand(rows):
    pairs = {}
    for pa, va, pages in rows:
        for i in range(pages):
            address = pa + PAGE * i
            if address in pairs:
                raise ValueError(f'duplicate region page {address:#x}')
            pairs[address] = va + PAGE * i
    return pairs


def products(case, root, target):
    descriptors = load(root / 'C-v1/descriptor-products.json')['rows']
    inputs = [struct.unpack_from('<QQI', bytes.fromhex(r['raw']), 16) for r in descriptors]
    reader = regions.live.LoaderBacking(case['plan'])
    try:
        for span in target['overlays']:
            reader.write(span['address'], bytes.fromhex(span['data']))
        count = int.from_bytes(reader.read(commit.fixups.pa(case, 0xa5a58), 4), 'little')
        assert 1 <= count <= len(inputs)
        start = commit.fixups.pa(case, 0xa5a60)
        rows = [struct.unpack('<QQI', reader.read(start + 24 * i, 20)) for i in range(count)]
    finally:
        reader.close()
    assert expand(rows) == expand(inputs)
    assert all(a[2] >= b[2] for a, b in zip(rows, rows[1:]))
    boot, = [entry for desc, entry in zip(descriptors, inputs) if desc['name'] == 'BootArgs']
    free, = [entry for desc, entry in zip(descriptors, inputs) if desc['name'] == 'AVAILABLE']
    assert boot[0] + PAGE == free[0] and boot[1] + PAGE == free[1]
    assert rows[0] == (boot[0], boot[1], boot[2] + free[2])
    return dict(count=count, distinct_pages=sum(n for _, _, n in rows),
                rows=[dict(physical=hex(pa), virtual=hex(va), pages=n) for pa, va, n in rows])


def originals(case, root, out):
    state = load(root / 'commit-checkpoint.json.gz')
    assert state['stop'] == commit.fixups.base(case) + 0x89094 and not state['status']
    targets = regions.original_stages(case, original_parent(state), state, out)
    report = products(case, root, targets[0][1])
    save(out / 'original-products.json', report)
    print('regions', report['count'], report['rows'][0], flush=True)
    counters = load(root / 'commit/segments.json')[-1]['counters']
    prefix = ordering.counts(case, counters, [item for _, item in targets])
    save(out / 'own-original-prefix.json', prefix)
    final = targets[-1][1]
    assert final['stop'] == commit.fixups.base(case) + 0x89384
    path = out / 'ordering-target.json.gz'
    if not path.exists():
        compressed(path, ordering.original(case, original_parent(final), final, out))
    return targets, load(path)


def saved_cpu(own, architecture, path):
    return dict(result=own['result'], final_state=own['final_state'],
                overlays=own['overlays'], standard_pauth_keys=own['standard_pauth_keys'],
                architecture=architecture, source=str(path), target_state_imported=False)


def canonical_spans(receipt):
    return dict(receipt, overlays=[dict(address=a, data=data.hex())
                                 for a, data in memory_runs(receipt['overlays'])])


def compare(case, root, out, targets, ordered):
    assert load(root / 'C-v1/checks.json')['status'] == 'PASS_PHYSICAL_SLOT_TABLES'
    co = out / 'C-v1'
    co.mkdir(exist_ok=True)
    path = root / 'C-v1/C.json.gz'
    g = load(path)
    mapped = commit.find(g)
    own = saved_cpu(mapped, g['architecture'], path)
    counters = mapped['barrier_completion']
    del g, mapped
    rp = co / 'C.json.gz'
    if not rp.exists():
        compressed(rp, regions.reference(case, own, co))
    region_result = load(rp)
    # Compare bytes independent of the replay writer's allocation boundaries.
    comparable = dict(region_result, stages=[canonical_spans(r) for r in region_result['stages']])
    row = regions.compare(case, [(name, canonical_spans(t)) for name, t in targets], comparable, co)
    assert not row['errors'], row['errors']
    report = products(case, root, region_result['stages'][0])
    assert report == load(out / 'original-products.json')
    save(co / 'products.json', report)
    prior = saved_cpu(region_result['stages'][-1], region_result['architecture'], rp)
    prior['ordering_prefix'] = ordering.counts(case, counters, region_result['stages'])
    folder = co / 'ordering'
    folder.mkdir(exist_ok=True)
    op = folder / 'C.json.gz'
    if not op.exists():
        compressed(op, ordering.reference(case, prior, folder))
    reference = load(op)
    summary = ordering.compare(case, canonical_spans(ordered), canonical_spans(reference), folder)
    assert not summary['errors'], summary['errors']
    assert summary['stop'] == hex(commit.fixups.base(case) + 0x893a4)
    save(folder / 'checks.json', summary)
    print(row['status'], report['count'], summary['status'], summary['stop'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=OUTPUT)
    parser.add_argument('--targets-only', action='store_true')
    opts = parser.parse_args()
    out = opts.root / 'regions'
    out.mkdir(exist_ok=True)
    case = fixture(opts.root)
    if not (out / 'input.json.gz').exists():
        compressed(out / 'input.json.gz', case)
    assert load(out / 'input.json.gz') == case
    if (out / 'ordering-target.json.gz').exists():
        targets = [(name, load(out / name / 'target.json.gz')) for name in ('regions-sort', 'phase')]
        ordered = load(out / 'ordering-target.json.gz')
    else:
        targets, ordered = originals(case, opts.root, out)
    if not opts.targets_only:
        compare(case, opts.root, out, targets, ordered)


if __name__ == '__main__':
    main()
