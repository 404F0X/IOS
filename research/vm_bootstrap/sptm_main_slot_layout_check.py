"""Follow the loader slot through the actual runtime descriptor and layout."""
import argparse
from pathlib import Path

import sptm_main_source_layout_check as layout
import sptm_main_source_slot_check as slot
from vnode_reference_check import compressed, load, save

top = layout.top
descriptors = layout.cold.prior.descriptors
SLOT = top.Q / 'sptm-main-source-slot'
OLD = top.Q / 'sptm-main-source-layout'


def replay(case, parent, out, label, target, **kwargs):
    path = out / (label + '-target.json.gz')
    if path.exists() and (out / (label + '-read-proof.json')).exists():
        return load(path)
    return top.replay(case, parent, target, out, label, **kwargs)


def descriptor_prefix(target, base):
    # 749F4 branches to 74A6C. The next call signs LR=74A80 at 72858,
    # then spills the first pair at 72860. End before this entire call.
    seam = base + 0x74a6c
    index = target['trace'].index(seam)
    assert target['trace'][index - 1] == base + 0x749f4
    assert target['trace'][index + 5] == base + 0x72858
    events = target['architecture_events']
    event, = [i for i, e in enumerate(events)
              if e['pc'] == base + 0x72858 and e['operand'] == base + 0x74a80]
    assert events[event - 1]['value'] == base + 0x749f0
    accesses = target['accesses']
    pair = next(i for i, row in enumerate(accesses) if row[1] == base + 0x74a84)
    first = max(i for i in range(pair) if accesses[i][1] == base + 0x72860) - 1
    assert [row[1] - base for row in accesses[first - 1:first + 2]] == [0x727a4, 0x72860, 0x72860]
    return dict(target, instructions=index, stop=seam, frame=target['seams'][str(seam)],
                trace=target['trace'][:index], fetches=target['fetches'][:index],
                accesses=accesses[:first], translated_accesses=target['translated_accesses'][:first],
                architecture_events=events[:event], helper_return=None,
                seams={k: v for k, v in target['seams'].items() if int(k) != seam})


def runtime(case, parent, out):
    path = out / 'descriptors-target.json.gz'
    if path.exists():
        return load(path)
    base = top.fixups.base(case)
    prefix = descriptor_prefix(load(OLD / 'descriptors-target.json.gz'), base)
    prefix = replay(case, parent, out, 'image-optional', prefix)
    suffix_path = out / 'runtime-target.json.gz'
    if not suffix_path.exists():
        compressed(suffix_path, descriptors.descriptor_original(case, top.after(parent, prefix), out))
    suffix = load(suffix_path)
    assert suffix['initial_frame'] == prefix['frame']
    assert not suffix['status'] and suffix['stop'] == base + 0x74d38
    merged = dict(suffix, initial_frame=prefix['initial_frame'],
                  instructions=prefix['instructions'] + suffix['instructions'],
                  seams={**prefix['seams'], **suffix['seams']},
                  reused_current_scope_words=prefix['instructions'])
    for name in ('trace', 'fetches', 'accesses', 'translated_accesses', 'architecture_events'):
        merged[name] = prefix[name] + suffix[name]
    compressed(path, merged)
    return merged


def targets(case, out):
    _, stages, _ = top.tail.read_parent(layout.OLD / 'producer/prefix')
    copied = load(SLOT / 'copy-target.json.gz')
    dt = load(SLOT / 'DT-target.json.gz')
    parent = top.after(stages[-1], dt)
    header = replay(case, parent, out, 'header', load(layout.FIRST / 'header-target.json.gz'),
                    known=[0, *range(19, 31)])
    known = set(load(layout.FIRST / 'register-definition-proof.json')['final_known_GPRs'])
    parent['overlays'] = header['overlays']
    parent = top.entropy.frame_after(parent, header, known=known)
    parent['frame']['x'][1] = case['entropy_capacity']
    entropy = replay(case, parent, out, 'first-entropy', load(layout.FIRST / 'first-entropy-target.json.gz'))
    parent = top.after(parent, entropy)
    history = []
    for label in ('tail', 'workspace', 'range'):
        item = replay(case, parent, out, label, load(OLD / (label + '-target.json.gz')))
        parent = top.after(parent, item)
        history.append(item)
    emitted = runtime(case, parent, out)
    history.append(emitted)
    parent = top.after(parent, emitted)
    target = replay(case, parent, out, 'layout', load(OLD / 'target.json.gz'))
    return stages, [copied, dt, header, entropy], history, target


def reference(case, stages, out, continuation=None):
    def source(ctx):
        return slot.publish(ctx['reader'], ctx['domain'].write_physical, case, 'independent', out)
    return layout.reference(case, stages, out, copy_source=source, continuation=continuation)


def compare(case, first, history, target, own, out):
    source = own['continuation']['continuation']['copy_source']
    assert source == load(SLOT / 'publication.json')
    case = dict(case, raw_map_controls=source['raw_map_controls'])
    checks = layout.producer_checks(case, first, history, own, out)
    result = layout.compare(case, target, own, out)
    assert not result['errors'] and not any(item['errors'] for item in checks), checks
    rows = load(out / 'descriptor-products.json')['rows']
    boot, = [row for row in rows if row['name'] == 'BootArgs']
    free, = [row for row in rows if row['name'] == 'AVAILABLE']
    address, size = source['raw_map_controls']['BootArgs']
    assert address == boot['physical'] and address + size == boot['end'] == free['physical']
    pages = [pa for row in rows for pa in range(row['physical'], row['end'], 0x4000)]
    assert len(rows) == 22 and len(pages) == len(set(pages))
    result.update(status='PASS_LOADER_SLOT_LAYOUT', actual_same_main=False,
                  explicit_copy_abi=True, bootargs=hex(address), available=hex(free['physical']),
                  distinct_pages=len(set(pages)), runtime_new_words=history[-1]['newly_executed_words'],
                  checks=checks, native_boot_admission=False)
    save(out / 'checks.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=SLOT / 'layout')
    parser.add_argument('--reference-name', default='C-v1')
    args = parser.parse_args()
    out = args.output
    out.mkdir(exist_ok=True)
    case = load(SLOT / 'input.json.gz')
    case['helper_ranges'] = layout.fixture()['helper_ranges']
    stages, first, history, target = targets(case, out)
    print('runtime words', history[-1]['newly_executed_words'], flush=True)
    co = out / args.reference_name
    co.mkdir(exist_ok=True)
    path = co / 'C.json.gz'
    if not path.exists():
        compressed(path, reference(case, stages, co))
    row = compare(case, first, history, target, load(path), co)
    print(row['status'], row['bootargs'], row['available'], row['distinct_pages'])


if __name__ == '__main__':
    main()
