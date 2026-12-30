"""Finish the ordinary virtual descriptor factory from initMemoryEntries.

Import only the adjacent completed family constructor's MixedData class
metadata/expansion, retaining current APFS counters. Use a finite typed object
magazine and the existing ordinary heap for its variable buffer. The actual
allocator and constructors produce all objects and data. The variable view's
compiled unprocessed declaration selects the ordinary-heap fallback explicitly
in this software profile. Stop at the original factory return or the first
unprovided runtime dependency; no prepare or later I/O is invoked.
"""
import argparse
import gzip
import json
from pathlib import Path

import apfs_nx_descriptor_check as descriptor
from apfs_nx_descriptor_check import (ACTORS, B, KC, LIVE, OBJECT_BYTES,
    ROOT_META, BACKING, add_words, compressed, drive, load, memory, parent,
    save, select, stop, value)

ENTRY, RETURN = B+0x866399c, B+0xa15cef4
META, OBJECT_VIEW, DATA_VIEW = B+0xaba2af8, B+0x7ae6920, B+0x7af0270
OBJECT_ALLOCATOR, OBJECT_RETURN = B+0x8666184, B+0x8663da0


def image(k):
    return add_words(k, descriptor.image(k), [(0x866399c, 0x8663b60),
        (0x8663d58, 0x8663e48), (0x8666184, 0x8666234)])


def metadata_seed(path):
    with gzip.open(path, 'rt', encoding='utf-8') as f:
        old = json.load(f)
    spans = [(int(r['address'], 0), bytes.fromhex(r['data_hex'])) for r in old['memory']]

    def read(a, n):
        result, present = bytearray(n), bytearray(n)
        for start, raw in spans:
            lo, hi = max(start, a), min(start+len(raw), a+n)
            if lo < hi:
                result[lo-a:hi-a] = raw[lo-start:hi-start]
                present[lo-a:hi-a] = bytes([1])*(hi-lo)
        assert all(present), (hex(a), n)
        return bytes(result)

    raw = read(META, 40)
    expansion = int.from_bytes(raw[8:16], 'little')
    canonical = B | (int.from_bytes(raw[:8], 'little') & 0xffffffffffff)
    assert int.from_bytes(raw[16:24], 'little') == ROOT_META
    assert int.from_bytes(raw[32:36], 'little') == 40
    assert int.from_bytes(raw[36:40], 'little') == 0
    return dict(source=str(path), stage='completed 86666d0 family static constructor, before first instance',
        class_name='_IOMemoryDescriptorMixedData', instance_bodies_imported=False,
        blocks=[dict(address=META, data=(canonical.to_bytes(8, 'little')+raw[8:]).hex(),
            raw_data=raw.hex(), role='actual 40-byte metaclass; inherited canonical-pointer software ABI'),
            dict(address=expansion, data=read(expansion, 24).hex(), role='actual class ExpansionData')])


def attach(c, seed):
    added = []
    for r in seed['blocks']:
        a, raw = r['address'], bytes.fromhex(r['data'])
        m = memory(c['blocks'])
        present = [a+i in m for i in range(len(raw))]
        if all(present):
            assert bytes(m[a+i] for i in range(len(raw))) == raw
        else:
            assert not any(present)
            c['blocks'].append(dict(address=a, data=raw.hex(), source=r['role']))
            added.append(dict(address=hex(a), bytes=len(raw)))
    return added


def stock(cases, k):
    raw, _ = parent.section(k, OBJECT_VIEW+0x2c, 4)
    requested = int.from_bytes(raw, 'little') & 0xfffff8
    assert requested == 40
    for c in cases.values():
        assert OBJECT_VIEW not in memory(c['blocks'])
        parent.declare(c, k, OBJECT_VIEW+0x2c, 4)
    inv = parent.Inventory(k)
    inv.next_index, inv.next_address = 688, B+0x1de00000
    inv.zone(cases, OBJECT_VIEW, (requested+15) & ~15)
    zone = inv.zones[OBJECT_VIEW]
    return dict(source='explicit finite software typed object magazine',
        index=688, requested_bytes=requested, element_bytes=48,
        view=hex(OBJECT_VIEW), zone=hex(zone['zone']), cache=hex(zone['cache']),
        pointers=[hex(p) for p in zone['pointers']])


def variable_declaration(c, k):
    m = memory(c['blocks'])
    admitted = []
    for off, n in ((0x48, 4), (8, 8), (0x20, 2)):
        a = DATA_VIEW+off
        assert all(a+i not in m for i in range(n))
        raw = parent.declare(c, k, a, n)
        admitted.append(dict(address=hex(a), bytes=n, data=raw.hex()))
    assert value(memory(c['blocks']), DATA_VIEW+0x48, 4) == 0x61
    assert value(memory(c['blocks']), DATA_VIEW+8) == value(memory(c['blocks']), DATA_VIEW+0x20, 2) == 0
    return dict(fields=admitted, flags=hex(0x61),
        policy='explicit compiled unprocessed variable-view profile: no data-heap flag or typed-var-heap flag; zero view stats/start fall back to inherited KHEAP_DEFAULT',
        native_boot_processed_view_observed=False)


def summarize(rows):
    result = dict(rows=rows, executed_words=sum(r['words'] for r in rows),
        stop=rows[-1]['stop'], strict=rows[-1]['strict'])
    if rows[-1]['strict']:
        kind, pc, address, n = rows[-1]['strict'][0]
        result['missing'] = dict(kind=kind, pc=hex(pc), address=hex(address), bytes=n)
    return result


def run_one(root, args, k, words, seed):
    cases = {a: load(args.parent/root.name/f'{a}.json.gz') for a in ACTORS}
    first = cases['target']
    m = memory(first['blocks'])
    obj, capacity, mapper = first['registers'][:3]
    assert first['entry'] == ENTRY and mapper == 0
    assert value(m, obj+0x90) == 0 and value(m, obj+0x50) == 4096
    page = bytes(m[BACKING+i] for i in range(4096))
    counts = [value(m, p, n) for p, n in ((OBJECT_BYTES, 8), (ROOT_META+0x24, 4))]
    admitted = {a: attach(c, seed) for a, c in cases.items()}
    inventory = stock(cases, k)
    variable = {a: variable_declaration(c, k) for a, c in cases.items()}
    for c in cases.values():
        c['descriptor_finish_profile'] = dict(metadata=seed['source'],
            typed_stock=inventory, variable_view=variable['target'],
            supplied_call_returns=False)
    rows = drive(root/'finish', cases, words, k, RETURN)
    report = dict(execution=summarize(rows), descriptor=hex(obj), requested_capacity=capacity,
        mapper=hex(mapper), metadata_admitted=admitted['target'],
        object_stock=inventory, variable_view=variable['target'],
        completed=not rows[-1]['strict'], boundary='original IOMemoryDescriptor factory caller A15CEF4')
    if report['completed']:
        comparisons = {}
        for a, c in cases.items():
            m = memory(c['blocks'])
            assert c['entry'] == RETURN and c['registers'][0] == obj
            mixed = value(m, obj+0x90)
            data, length, allocated = (value(m, mixed+p) for p in (0x10, 0x18, 0x20))
            assert mixed == int(inventory['pointers'][-1], 0)
            assert value(m, mixed+8, 4) == 1 and value(m, META+0x24, 4) == 1
            assert length == 48 and allocated == capacity
            assert value(m, data) == mapper
            assert value(m, data+0x28, 4) == value(m, obj+0x98, 4) == 1
            assert value(m, data+0x2c, 1) == 64 and value(m, data+0x20) == 0
            assert value(m, OBJECT_BYTES) == counts[0]+40
            assert value(m, ROOT_META+0x24, 4) == counts[1]+1
            assert bytes(m[BACKING+i] for i in range(4096)) == page
            comparisons[a] = dict(factory_return=hex(c['registers'][0]), mixed_data=hex(mixed),
                mixed_object_bytes=bytes(m[mixed+i] for i in range(40)).hex(),
                buffer=hex(data), capacity=allocated, appended_length=length,
                buffer_bytes=bytes(m[data+i] for i in range(capacity)).hex(),
                descriptor_bytes=bytes(m[obj+i] for i in range(176)).hex(),
                flags=hex(value(m, obj+0x20, 4)), length=value(m, obj+0x50),
                descriptor_pages=value(m, obj+0x98, 4), data_page_count=value(m, data+0x28, 4),
                initialized=value(m, obj+0x8c, 1), page_payload_preserved=True,
                root_class_count=[counts[1], value(m, ROOT_META+0x24, 4)],
                object_bytes_count=[counts[0], value(m, OBJECT_BYTES)])
        report['results'] = comparisons
    for a, c in cases.items():
        compressed(root/f'{a}.json.gz', c)
    save(root/'report.json', report)
    return report


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    k = KC(args.kernel)
    words = image(k)
    seed = metadata_seed(args.seed)
    save(args.output/'seed.json', seed)
    save(args.output/'source.json', dict(
        public_source={
            'iokit/Kernel/IOMemoryDescriptor.cpp:4442-4483': 'initMemoryEntries allocates MixedData, appends ioGMDData and initializes mapper/page/DMAMap fields',
            'iokit/Kernel/IOMemoryDescriptor.cpp:2318-2322': 'the caller subsequently sets ioGMDData.fPageCnt to descriptor _pages',
            'iokit/Kernel/IOMemoryDescriptor.cpp:6167-6200': 'MixedData class, factory and capacity allocation'},
        metadata_source=str(args.seed), instance_bodies_imported=False,
        allocator=hex(OBJECT_ALLOCATOR), allocator_meta_slot=hex(B+0x7a9acf8),
        fixed_view=hex(OBJECT_VIEW), variable_view=hex(DATA_VIEW),
        variable_view_profile='compiled unprocessed declaration + inherited ordinary heap fallback; separate from native boot-processed view',
        entry=hex(ENTRY), endpoint=hex(RETURN),
        implementation='actual KC words and existing scalar-C transcription; strict reads/writes'))
    save(args.output/'experiment.json', dict(hypothesis=__doc__,
        expected='actual MixedData object/buffer allocation and initMemoryEntries produce successful original factory return',
        failure='prefilled call return/object body, overwritten prior counters, KC/C divergence, or continuation past first runtime dependency'))
    reports = {name: run_one(args.output/name, args, k, words, seed) for name in ('vm', '8g')}
    complete = all(r['completed'] for r in reports.values())
    result = dict(status='PASS_APFS_NX_DESCRIPTOR_FINISH' if complete else 'PASS_APFS_NX_DESCRIPTOR_FINISH_BOUNDARY',
        reports=reports, factory_returned=complete,
        profile='ordinary offline software allocation with archived class metadata and explicit unprocessed variable-view fallback',
        native_boot_variable_view='not captured', later_prepare_or_IO_invoked=False)
    save(args.output/'compact.json', result)
    for name, r in reports.items():
        print(name, r['execution']['executed_words'], r['execution']['stop'], r['execution']['strict'], flush=True)
    print(result['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-map-range')
    p.add_argument('--seed', type=Path, default=descriptor.SEED_SOURCE)
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-descriptor-finish')
    run(p.parse_args())
