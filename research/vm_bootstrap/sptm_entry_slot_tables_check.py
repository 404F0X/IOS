"""Advance the disjoint physical-entry layout using each recipient's own RAM."""
import argparse
import copy
from pathlib import Path

import sptm_main_source_commit_check as commit
from vnode_reference_check import compressed, load, save

tables = commit.prior
inventory = commit.source
Q = commit.Q
ENTRY = Q / 'sptm-entry-source-slot'
LAYOUT = Q / 'sptm-entry-slot-copy/layout'
OUTPUT = Q / 'sptm-entry-slot-tables'


def fixture():
    case = load(LAYOUT / 'input.json.gz')
    profile = commit.fixture()
    for key in ('helper_ranges', 'software_dram_initial_resource', 'leaf_commit_barrier_domain',
                'barrier_image_base', 'tables_continuation', 'commit_continuation'):
        case[key] = profile[key]
    case['helper_abi']['ret'] = commit.fixups.base(case) + 0x89094
    case['commit_continuation'].update(
        original_prefix='own physical-entry inventory and reserve',
        C_prefix='own C physical-entry 88A78 checkpoint, own inventory and reserve')
    case['tables_continuation']['barriers'] = 'single PE synchronous Normal RAM after first DMB checkpoint'
    case['name'] = 'physical-entry-slot-tables'
    return case


def original_parent(target):
    entry = load(ENTRY / 'input.json.gz')
    mmu = load(ENTRY / 'mmu' / (entry['name'] + '-target.json.gz'))
    return inventory.top.after(mmu, target)


def run_inventory(case, out):
    path = out / 'inventory-target.json.gz'
    if not path.exists():
        start = tables.compact(load(LAYOUT / 'layout-target.json.gz'))
        assert not start['status'] and start['stop'] == commit.fixups.base(case) + 0x88a78
        local = copy.deepcopy(case)
        local['helper_abi']['ret'] = commit.fixups.base(case) + 0x88f14
        target = inventory.original(local, original_parent(start), start, out)
        compressed(path, target)
    target = load(path)
    assert not target['status'] and target['stop'] == commit.fixups.base(case) + 0x88f14
    print('inventory', target['instructions'], len(target['accesses']), hex(target['stop']), flush=True)
    checkpoint = out / 'inventory-checkpoint.json.gz'
    if not checkpoint.exists():
        compressed(checkpoint, tables.compact(target))


def compare_inventory(case, out, co):
    import sptm_entry_slot_reference as reference
    result = reference.saved_recipient(LAYOUT / 'C-v1/C.json.gz')
    own = dict(architecture=result['architecture'], continuation=load(co / 'inventory.json.gz'))
    target = load(out / 'inventory-target.json.gz')
    row = inventory.compare(case, target, own, co, inventory_only=True)
    assert not row['errors'] and not row['strict'], row['errors']
    products = load(co / 'descriptor-products.json')
    boot, = [s for s in products['rows'] if s['name'] == 'BootArgs']
    free, = [s for s in products['rows'] if s['name'] == 'AVAILABLE']
    producer = load(LAYOUT.parent / 'analysis-tree-original.json')['producer']
    assert boot['physical'] == producer['BootArgs_address']
    assert boot['end'] == free['physical'] == producer['top']
    base = case['fields']['phys_base']
    dense = row['stages'][0]['result']['metadata_physical']
    reader = inventory.top.dtmain.LoaderBacking(case['plan'])
    try:
        for span in target['overlays']:
            reader.write(span['address'], bytes.fromhex(span['data']))
        metadata = {}
        for desc, pa in ((boot, boot['physical']), (free, free['end'] - 0x4000)):
            slot = dense + ((pa - base) >> 14) * 16
            raw = reader.read(slot, 16)
            assert raw[2] == desc['kind']
            metadata[desc['name']] = dict(page=hex(pa), slot=hex(slot), kind=raw[2], raw=raw.hex())
    finally:
        reader.close()
    row.update(status='PASS_PHYSICAL_SLOT_INVENTORY', slots=metadata,
               origin='own 88A78 physical entry for each consumer')
    save(co / 'inventory-checks.json', row)
    print(row['status'], row['ordered_accesses'], row['mutable_physical_bytes'], metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=OUTPUT)
    parser.add_argument('--compare-inventory', action='store_true')
    parser.add_argument('--reference-name', default='C-v1')
    args = parser.parse_args()
    out = args.output
    assert out.is_dir()
    case = fixture()
    path = out / 'input.json.gz'
    if not path.exists():
        compressed(path, case)
    assert load(path) == case
    if args.compare_inventory:
        compare_inventory(case, out, out / args.reference_name)
    else:
        run_inventory(case, out)


if __name__ == '__main__':
    main()
