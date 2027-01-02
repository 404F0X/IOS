"""Physical loader X0 through main workspace and the disjoint layout."""
from pathlib import Path
import argparse

import sptm_entry_slot_copy_check as physical
import sptm_main_slot_layout_check as slot
from vnode_reference_check import compressed, load, save


top = physical.top
layout = slot.layout
PRIOR = physical.Q / 'sptm-entry-slot-copy'


def advance(case, parent, out, label, run, end):
    path = out / (label + '-target.json.gz')
    if not path.exists():
        compressed(path, run(case, parent, out))
    target = load(path)
    assert target['stop'] == top.fixups.base(case) + end, (label, target['strict'])
    assert target['initial_frame']['x'] == parent['frame']['x']
    print(label, target['instructions'], hex(target['stop']), flush=True)
    return target, top.after(parent, target)


def targets(case, out):
    stages, _, _ = physical.predecessor(physical.fixture(), out)
    copied = load(PRIOR / 'copy-target.json.gz')
    dt = load(PRIOR / 'DT-target.json.gz')
    parent = top.after(stages[-1], dt)
    # The shared runner reads these two backend settings from the older
    # software CPU. Check them against the physical producer before using it.
    controls = load(top.Q / 'sptm-entry-pauth/cold-source-ready-target.json.gz')['frame']
    for key in ('backend_SCR_EL3', 'backend_HCR_EL2'):
        assert controls[key] == stages[2]['frame'][key]
    header, parent = advance(case, parent, out, 'header', top.header.original, 0x751f0)
    top.header.register_proof(case, header, out)
    assert parent['frame']['x'][1] == case['entropy_capacity']
    entropy, parent = advance(case, parent, out, 'first-entropy', top.entropy.original, 0x736cc)
    tail, parent = advance(case, parent, out, 'tail', top.tail.original, 0x736f4)
    workspace, parent = advance(case, parent, out, 'workspace', slot.descriptors.mainws.original_main, 0x73914)
    history = [tail, workspace]
    for label in ('range', 'descriptors', 'layout'):
        saved = load(slot.SLOT / 'layout' / (label + '-target.json.gz'))
        item = slot.replay(case, parent, out, label, saved)
        parent = top.after(parent, item)
        history.append(item)
    return stages, [copied, dt, header, entropy], history[:4], history[-1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=PRIOR / 'layout')
    parser.add_argument('--reference-name', default='C-v1')
    args = parser.parse_args()
    out = args.output
    out.mkdir(exist_ok=True)
    case = physical.fixture()
    case['helper_ranges'] = layout.fixture()['helper_ranges']
    ip = out / 'input.json.gz'
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    stages, first, history, target = targets(case, out)
    co = out / args.reference_name
    co.mkdir(exist_ok=True)
    path = co / 'C.json.gz'
    if not path.exists():
        compressed(path, layout.reference(case, stages, co, dt_reference=physical.reference))
    own = load(path)
    source = own['continuation']['continuation']['copy_source']
    assert source == load(PRIOR / 'analysis-tree-original.json')
    assert source['physical_entry_connected'] and source['actual_same_main']
    case['raw_map_controls'] = source['raw_map_controls']
    checks = layout.producer_checks(case, first, history, own, co)
    result = layout.compare(case, target, own, co)
    assert not result['errors'] and not any(item['errors'] for item in checks), checks
    products = load(co / 'descriptor-products.json')
    assert products == load(slot.SLOT / 'layout/C-v1/descriptor-products.json')
    pages = [page for row in products['rows'] for page in range(row['physical'], row['end'], 0x4000)]
    assert len(set(pages)) == len(pages) == 16375
    result.update(status='PASS_PHYSICAL_SLOT_LAYOUT', checks=checks,
                  actual_same_main=True, physical_entry_connected=True,
                  entry_X0=hex(own['prepublication']['entry_X0']),
                  new_header_to_workspace_words=sum(t['instructions'] for t in first[2:] + history[:2]),
                  read_proved_words=sum(t['instructions'] for t in history[2:] + [target]),
                  distinct_descriptor_pages=len(pages))
    save(co / 'checks.json', result)
    print(result['status'], result['new_header_to_workspace_words'], result['read_proved_words'])


if __name__ == '__main__':
    main()
