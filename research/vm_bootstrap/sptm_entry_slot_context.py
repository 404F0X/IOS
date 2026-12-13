"""Publish the corrected recipient's own roots and inspect its resulting translations."""
import argparse
from pathlib import Path

import sptm_main_source_context_check as context
from sptm_entry_slot_regions import canonical_spans, saved_cpu
from sptm_entry_slot_tables_check import Q, OUTPUT, original_parent
from sptm_main_page_inventory import Snapshot, PAGE
from vnode_reference_check import compressed, load, save


def installed(path, rows):
    receipt = load(path)
    bank = receipt['software_cpu_bank_after']
    memory = Snapshot(path)
    root = bank['ttbr1_el1']
    result = {}
    for row in rows:
        if row['name'] not in ('BootArgs', 'AVAILABLE'):
            continue
        offset = 0 if row['name'] == 'BootArgs' else (row['pages'] - 1) * PAGE
        raw = bytes.fromhex(row['raw'])
        va = int.from_bytes(raw[24:32], 'little') + offset
        slot, pa = memory.leaf(root, va)
        assert pa == row['physical'] + offset
        result[row['name']] = dict(va=hex(va), slot=hex(slot), pa=hex(pa))
    assert result['BootArgs']['pa'] != result['AVAILABLE']['pa']
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=OUTPUT)
    parser.add_argument('--output', type=Path, default=Q / 'sptm-entry-slot-context')
    args = parser.parse_args()
    root = args.root
    out = args.output
    prior = root / 'regions'
    case = load(prior / 'input.json.gz')
    profile = context.fixture()
    for key in ('helper_ranges', 'context_software_domain', 'context_scope'):
        case[key] = profile[key]
    assert load(prior / 'C-v1/ordering/checks.json')['status'] == 'PASS_SAME_MAIN_SOURCE_ORDERING'
    ip = out / 'input.json.gz'
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    tp = out / 'target.json.gz'
    if not tp.exists():
        before = load(prior / 'ordering-target.json.gz')
        assert before['stop'] == context.fixups.base(case) + 0x893a4
        compressed(tp, context.original(case, original_parent(before), before, out))
    co = out / 'C-v1'
    co.mkdir(exist_ok=True)
    cp = co / 'C.json.gz'
    if not cp.exists():
        source = prior / 'C-v1/ordering/C.json.gz'
        before = load(source)
        saved = saved_cpu(before, before['architecture'], source)
        compressed(cp, context.reference(case, saved, co))
    target, own = load(tp), load(cp)
    summary = context.compare(case, canonical_spans(target), canonical_spans(own), co)
    assert not summary['errors'], summary['errors']
    products = load(root / 'C-v1/inventory-checks.json')['products']
    assert summary['software_cpu_bank_after'] == {
        'ttbr0_el1': int(products['second_root'], 16), 'ttbr1_el1': int(products['root'], 16)}
    rows = load(root / 'C-v1/descriptor-products.json')['rows']
    mappings = installed(tp, rows)
    assert mappings == installed(cp, rows)
    summary.update(status='PASS_PHYSICAL_SLOT_CONTEXT', physical_entry_connected=True,
                   installed_translations=mappings)
    save(co / 'checks.json', summary)
    print(summary['status'], summary['stop'], summary['strict'], mappings)


if __name__ == '__main__':
    main()
