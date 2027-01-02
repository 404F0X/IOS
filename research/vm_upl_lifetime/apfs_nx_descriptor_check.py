"""Execute the ordinary APFS IOMemoryDescriptor factory on both saved actors.

Hypothesis: the already executed adjacent family static constructor supplies
class metadata, while the inherited APFS KHEAP_DEFAULT and fresh finite stock
produce a new 176-byte object. The actual virtual-range initializer then
reaches its first unprovided task/map/service dependency. No object body or
successful initializer return is imported. Every executed KC word is compared
with the existing scalar-C transcription and strict memory callbacks.
"""
import argparse
import gzip
import json
from pathlib import Path

import apfs_nx_dk_check as prior
from apfs_nx_dk_check import (ACTORS, B, KC, LIVE, add_words, compressed,
    load, memory, parent, save, select, stop, value)
from apfs_nx_resolve_check import replenish
from apfs_media_service_check import drive

FACTORY, ALLOCATED, INITIALIZE = (B+n for n in (0x866708c, 0x86670dc, 0x8664120))
META, BASE_META, ROOT_META = (B+n for n in (0xaba2bd0, 0xaba2b80, 0xaba40e8))
CLASS_ZONE, OBJECT_BYTES = B+0x7a9a9a0, B+0xaba38c0
HEAP, BACKING = B+0x7a93b10, B+0x1dbe0000
SEED_SOURCE = LIVE.parent/'ane-driver-start-resources/phase-035.json.gz'


def image(k):
    return add_words(k, prior.image(k), [
        (0x866708c, 0x866717c), (0x866561c, 0x86656c8),
        (0x8664120, 0x8664bd8)])


def metadata_seed(path):
    with gzip.open(path, 'rt', encoding='utf-8') as f:
        old = json.load(f)
    spans = [(int(r['address'], 0), bytes.fromhex(r['data_hex'])) for r in old['memory']]

    def read(address, size):
        raw = bytearray(size)
        present = bytearray(size)
        for start, data in spans:
            lo, hi = max(address, start), min(address+size, start+len(data))
            if lo < hi:
                raw[lo-address:hi-address] = data[lo-start:hi-start]
                present[lo-address:hi-address] = b'\1'*(hi-lo)
        assert all(present), (hex(address), size)
        return bytes(raw)

    blocks = []
    for address in (META, BASE_META):
        raw = read(address, 40)
        expansion = int.from_bytes(raw[8:16], 'little')
        # The inherited APFS dual executor treats PAuth pointers as opaque
        # canonical identities, as its other imported class metadata does.
        canonical = (B | (int.from_bytes(raw[:8], 'little') & 0xffffffffffff)).to_bytes(8, 'little')
        blocks.append(dict(address=address, data=(canonical+raw[8:]).hex(),
            raw_data=raw.hex(), role='actual completed static class metadata',
            vptr_policy='canonical identity in inherited APFS PAuth software ABI'))
        blocks.append(dict(address=expansion, data=read(expansion, 24).hex(),
            role='actual static-class ExpansionData, not an instance'))
    blocks += [dict(address=ROOT_META+0x24, data=read(ROOT_META+0x24, 4).hex(),
                    role='root class count; retain APFS value when already present'),
               dict(address=OBJECT_BYTES, data=read(OBJECT_BYTES, 8).hex(),
                    role='object byte counter; retain APFS value when already present'),
               dict(address=CLASS_ZONE, data=bytes(8).hex(),
                    role='cold image null class-zone under actual skip-zone policy')]
    return dict(source=str(path), source_stage='complete 86666d0 family static constructor returned, before first descriptor',
        copied_instance_bodies=False, blocks=blocks,
        class_zone_evidence='driver_start_resources.py:119-123; actual subsequent factory reads null and calls KHEAP_DEFAULT',
        existing_counters_policy='retain current APFS counters and associations')


def attach_seed(c, seed):
    admitted = []
    for row in seed['blocks']:
        address, raw = row['address'], bytes.fromhex(row['data'])
        m = memory(c['blocks'])
        present = [address+i in m for i in range(len(raw))]
        if all(present):
            if address not in (ROOT_META+0x24, OBJECT_BYTES):
                assert bytes(m[address+i] for i in range(len(raw))) == raw
            continue
        assert not any(present), ('partial existing metadata', hex(address))
        c['blocks'].append(dict(address=address, data=raw.hex(), source=row['role']))
        admitted.append(dict(address=hex(address), bytes=len(raw), role=row['role']))
    c['descriptor_metadata_input'] = dict(source=seed['source'], admitted=admitted,
        instance_bodies_imported=False, existing_APFS_counters_retained=True)
    return admitted


def inventory(cases, k):
    sizes = parent.ordinary_sizes()
    size_index = next(i for i, size in enumerate(sizes) if size >= 0xb0)
    m = memory(cases['target']['blocks'])
    base_index = value(m, HEAP+0x16, 2)
    index, size = base_index+size_index, sizes[size_index]
    zone = B+0xab60f40+index*0xc0
    if zone not in m:
        inv = parent.Inventory(k)
        inv.next_index, inv.next_address = index, B+0x1dd00000
        inv.zone(cases, None, size)
        stock = inv.zones[size]
        pointers = stock['pointers']
        method = 'fresh ordinary default-heap magazine'
    else:
        cache = value(m, zone+0x40)
        count, slots = value(m, cache+4, 2), value(m, cache+8)
        if not count:
            for c in cases.values():
                replenish(c, index, size, B+0x1dd00000, 8)
            pointers = [B+0x1dd00000+i*0x4000 for i in range(8)]
            method = 'replenished existing ordinary default-heap magazine'
        else:
            pointers = [value(m, slots+8*i) for i in range(count)]
            method = 'existing ordinary default-heap magazine'
    assert all(B+0x1dd00000 <= p < B+0x1df00000 for p in pointers) or method.startswith('existing')
    return dict(method=method, heap=hex(HEAP), heap_zone_start=base_index,
        size_index=size_index, index=index, allocation_size=size,
        stock=[hex(p) for p in pointers], expected_lifo_address=hex(pointers[-1]))


def follow(root, cases, k, words, seed):
    first = cases['target']
    task = first['registers'][3]
    return_pc = first['registers'][30]
    for c in cases.values():
        assert c['entry'] == FACTORY and c['registers'][:4] == [BACKING, 4096, 2, task]
        assert task and value(memory(c['blocks']), B+0x7ad2790) == task
        attach_seed(c, seed)
    stock = inventory(cases, k)
    initial = memory(cases['target']['blocks'])
    initial_page = bytes(initial[BACKING+i] for i in range(4096))
    counters = [value(initial, p, n) for p, n in
        ((OBJECT_BYTES, 8), (META+0x24, 4), (BASE_META+0x24, 4), (ROOT_META+0x24, 4))]
    allocated = stop(root, 'allocated', cases, words, k, ALLOCATED)
    obj = cases['target']['registers'][0]
    assert obj == int(stock['expected_lifo_address'], 0)
    for c in cases.values():
        m = memory(c['blocks'])
        assert c['registers'][0] == obj
        assert value(m, obj) == B+0x7a9b580 and value(m, obj+8, 4) == 1
        assert value(m, obj+0x18) == value(m, obj+0x90) == 0
        assert value(m, OBJECT_BYTES) == counters[0]+0xb0
        assert [value(m, p+0x24, 4) for p in (META, BASE_META, ROOT_META)] == [n+1 for n in counters[1:]]
    entry = stop(root, 'virtual-entry', cases, words, k, INITIALIZE)
    for c in cases.values():
        x, m = c['registers'], memory(c['blocks'])
        assert x[:7] == [obj, c['sp'], 1, 0, task, 0x12, 0]
        assert value(m, x[1]) == BACKING and value(m, x[1]+8) == 4096
    boundary = drive(root/'initialize', cases, words, k, return_pc)
    for actor, c in cases.items():
        m = memory(c['blocks'])
        assert bytes(m[BACKING+i] for i in range(4096)) == initial_page
        compressed(root/f'{actor}.json.gz', c)
    m = memory(cases['target']['blocks'])
    final_counts = [value(m, p, n) for p, n in
        ((OBJECT_BYTES, 8), (META+0x24, 4), (BASE_META+0x24, 4), (ROOT_META+0x24, 4))]
    missing = boundary[-1]['strict']
    missing_detail = None
    if missing:
        kind, pc, address, width = missing[0]
        missing_detail = dict(kind=kind, pc=hex(pc), address=hex(address), bytes=width,
            role=('IOMapper::gSystem runtime publication' if address == B+0xab3f2c0
                  else 'unprovided external dependency'))
    return dict(allocated=allocated, virtual_entry=entry, initialize=boundary,
        descriptor=hex(obj), descriptor_size=0xb0, descriptor_vtable=hex(value(m, obj)),
        kernel_task=hex(task), direction_out=2, initializer_options=0x12,
        allocation=stock, counter_addresses=list(map(hex, (OBJECT_BYTES, META+0x24, BASE_META+0x24, ROOT_META+0x24))),
        counters_before=counters, counters_after=final_counts,
        original_payload_preserved=True, strict=missing, missing_dependency=missing_detail,
        executed_words=sum(r['words'] for group in (allocated, entry, boundary) for r in group),
        object_initialized_byte=value(m, obj+0x8c, 1),
        descriptor_initialization_returned=not bool(missing),
        stop=boundary[-1]['stop'], stopped_before_unprovided_dependency=bool(boundary[-1]['strict']))


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    seed = metadata_seed(args.seed_source)
    save(args.output/'seed.json', seed)
    absent = [str(args.parent/name/f'{actor}.json.gz') for name in ('vm', '8g') for actor in ACTORS
              if not (args.parent/name/f'{actor}.json.gz').exists()]
    if absent or args.prepare_only:
        save(args.output/'compact.json', dict(status='PREPARED_APFS_NX_DESCRIPTOR',
            missing_inputs=absent, seed='seed.json', executable_oracle=False,
            hypothesis=__doc__))
        print('PREPARED_APFS_NX_DESCRIPTOR', absent, flush=True)
        return
    save(args.output/'experiment.json', dict(hypothesis=__doc__,
        expected='actual class alloc and constructor, then virtual-range entry and exact first missing dependency',
        failure='unexpected allocation/metadata fields or divergence of KC and C',
        input='own apfs-nx-task actors plus minimal actual adjacent static metadata and finite software stock'))
    k = KC(args.kernel)
    words = image(k)
    reports = {}
    for name in ('vm', '8g'):
        cases = {actor: load(args.parent/name/f'{actor}.json.gz') for actor in ACTORS}
        reports[name] = r = follow(args.output/name, cases, k, words, seed)
        print(name, r['descriptor'], r['stop'], r['strict'], flush=True)
    save(args.output/'compact.json', dict(status='PASS_APFS_NX_DESCRIPTOR_BOUNDARY',
        reports=reports, seed='seed.json', hardware_input=False, device_completion=False,
        implementation='actual KC and existing scalar-C transcription; strict external dependencies',
        adjacent_input='class metadata and ExpansionData only; no descriptor instance body',
        software_allocation_inventory=True))
    print('PASS_APFS_NX_DESCRIPTOR_BOUNDARY', flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-task')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-descriptor')
    p.add_argument('--seed-source', type=Path, default=SEED_SOURCE)
    p.add_argument('--prepare-only', action='store_true')
    run(p.parse_args())
