"""Source-owned BootArgs slot at the 73670 function ABI and in the analysis ADT."""
import argparse
import copy
from pathlib import Path
import struct

import sptm_main_source_top_check as top
from vnode_reference_check import compressed, load, save


Q = top.Q
boot = top.boot
dt = top.dtmain
loader = top.loader
publication = top.publication


def fixture():
    case = top.fixture()
    case.update(name='loader-slot-copy-and-adt', actual_same_main=False,
                source_top_connection='loader r2 with software trailer at explicit 73670 X1')
    return case


def publish(reader, write, case, actor, out):
    producer = loader.handoff.produce(
        case['producer_raw'], reader.read, write, loader.source_services(case, actor))
    assert producer['status'] == 'PUBLISHED' and producer['BootArgs_retired_length'] == 736
    address = producer['BootArgs_address']
    assert address != case['bootargs_address']
    return publish_tree(reader, write, case, actor, out, producer, add_trailer=True)


def publish_tree(reader, write, case, actor, out, producer, *, add_trailer=False):
    """Build the analysis ADT from an existing producer and complete wire."""
    assert producer['status'] == 'PUBLISHED'
    address, size = producer['memory_map']['BootArgs']
    assert address == producer['BootArgs_address']
    assert address + size == producer['top'] == case['source_top_constraint']
    length = producer['BootArgs_retired_length']
    prefix = reader.read(address, length)
    trailer = bytes.fromhex(case['complete_source_input']['trailer'])
    assert length == 736 and length + len(trailer) == 0x488 <= size

    # The source and the analysis tree have different contents. Rebuild only
    # the latter with the producer's address, retaining the source's cmdline.
    plan = copy.deepcopy(case['publication'])
    plan['bootargs_raw'] = case['producer_raw']['bootargs_raw']
    layout = plan['bootargs_layout']
    layout['bootargs_off'] = address - layout['guest_base']
    layout['top_of_kernel_data'] = producer['top']
    plan['outputs'][0].update(address=address, size=size)
    assert plan['adt_layout']['address'] == producer['ADT_address']
    edit, = [row for row in plan['edits']
             if row['path'] == '/chosen/memory-map' and row['key'] == 'BootArgs']
    pair = struct.pack('<QQ', address, size)
    edit['data'] = pair.hex()
    writes = []

    def receive(pa, data):
        writes.append((pa, bytes(data)))
        return True

    if actor == 'original':
        result = publication.original(plan)
        for event in result['writes']:
            receive(event['address'], bytes.fromhex(event['data']))
    else:
        library = publication.load_library(publication.build(out / 'slot-publication'))
        result = publication.reference(plan, receive, library)
    assert not result['status']
    duplicate, tree = writes
    assert duplicate == (address, prefix)
    assert tree[0] == producer['ADT_address'] and tree[1].count(pair) == 1
    write(*tree)
    if add_trailer:
        write(address + length, trailer)
    assert reader.read(address, 0x488) == prefix + trailer
    controls = dict(case['raw_map_controls'], BootArgs=[address, size])
    return dict(producer=producer, raw_map_controls=controls,
                copy_va=address - case['fields']['phys_base'] + case['fields']['virt_base'],
                adt_bytes=len(tree[1]), adt_pair_offset=tree[1].index(pair),
                software_trailer_bytes=len(trailer), source_bytes=length,
                physical_entry_connected=False, native_boot_admission=False)


def targets(case, out):
    stages, parent = boot.replay_prefix(case, out)
    cp = out / 'copy-target.json.gz'
    if not cp.exists():
        reader = dt.LoaderBacking(case['plan'])
        try:
            for span in parent['overlays']:
                reader.write(span['address'], bytes.fromhex(span['data']))
            source = publish(reader, reader.write, case, 'original', out)
            parent['overlays'] = reader.state()['overlays']
        finally:
            reader.close()
        save(out / 'publication.json', source)
        # Function ABI only. Never change the saved full438 endpoint.
        parent['frame']['x'][1] = source['copy_va']
        compressed(cp, boot.original(case, parent, out))
    copied = load(cp)
    assert copied['stop'] == top.fixups.base(case) + 0x72924
    dp = out / 'DT-target.json.gz'
    if not dp.exists():
        compressed(dp, dt.original(case, top.after(parent, copied), out))
    return stages, copied, load(dp), load(out / 'publication.json')


def reference(case, stages, out, continuation=None):
    def copy_source(ctx):
        return publish(ctx['reader'], ctx['domain'].write_physical, case, 'independent', out)
    return dt.reference(case, stages, out, continuation=continuation, copy_source=copy_source)


def compare(case, copied, initialized, source, independent, out):
    own = independent['continuation']['continuation']
    assert own['copy_source'] == source
    checks = []
    for label, fn, target in [('copy', boot.compare, copied), ('DT', dt.compare, initialized)]:
        folder = out / label
        folder.mkdir(exist_ok=True)
        checks.append(fn(case, target, independent, folder))
    assert not any(check['errors'] for check in checks), checks
    address, size = source['raw_map_controls']['BootArgs']
    old = case['bootargs_address']
    offsets = set()
    for access in copied['translated_accesses']:
        if access['mode'] != 'r':
            continue
        pa = access['PA']
        assert not old <= pa < old + size
        if address <= pa < address + size:
            offsets.update(range(pa - address, pa - address + access['bytes']))
    assert offsets == set(range(0x488))
    assert checks[1]['phase'] == 3 and checks[1]['helper_return']
    result = dict(status='PASS_SOURCE_SLOT_COPY_DT', bootargs=hex(address),
                  adt_pair_offset=source['adt_pair_offset'], source_bytes=source['source_bytes'],
                  software_trailer_bytes=source['software_trailer_bytes'],
                  copy_bytes=len(offsets), copy_words=copied['instructions'],
                  dt_words=initialized['instructions'], phase=checks[1]['phase'],
                  stop=checks[1]['helper_return'], actual_same_main=False,
                  physical_entry_connected=False, native_boot_admission=False)
    save(out / 'checks.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Q / 'sptm-main-source-slot')
    parser.add_argument('--reference-name', default='C-v1')
    args = parser.parse_args()
    out = args.output
    assert out.is_dir()
    ip = out / 'input.json.gz'
    if not ip.exists():
        compressed(ip, fixture())
    case = load(ip)
    stages, copied, initialized, source = targets(case, out)
    co = out / args.reference_name
    co.mkdir(exist_ok=True)
    cp = co / 'C.json.gz'
    if not cp.exists():
        compressed(cp, reference(case, stages, co))
    print(compare(case, copied, initialized, source, load(cp), co))


if __name__ == '__main__':
    main()
