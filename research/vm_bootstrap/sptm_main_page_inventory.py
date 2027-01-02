"""Account for physical pages using the saved same-main 16 KiB tables."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import gzip
import json
from pathlib import Path
import struct


PAGE = 1 << 14
ADDRESS_MASK = 0xffffffffc000


def read_json(path):
    opener = gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rt', encoding='utf-8') as stream:
        return json.load(stream)


def decode_root_record(record, virtual, physical, path):
    if len(record) != 16:
        raise ValueError('expected a 16-byte dense metadata row')
    return dict(
        virtual=hex(virtual), physical=hex(physical), record=record.hex(),
        kind=record[2], level_byte_4=record[4], byte_9=record[9],
        counter_8=int.from_bytes(record[8:10], 'little'),
        flags=record[10], own_root_walk=path,
    )


class Snapshot:
    def __init__(self, path):
        spans = read_json(path)['overlays']
        self.data = {s['address']: bytes.fromhex(s['data']) for s in spans}
        self.starts = sorted(self.data)

    def read(self, address, size):
        index = bisect_right(self.starts, address) - 1
        if index >= 0:
            start = self.starts[index]
            offset = address - start
            data = self.data[start][offset:offset + size]
            if len(data) == size:
                return data
        raise ValueError(f'missing snapshot bytes at {address:#x} + {size}')

    def leaf(self, table, va):
        # Bound 87EE4 geometry and 16 KiB leaf stride in this layout.
        for shift in (36, 25, 14):
            slot = table + ((va >> shift) & 0x7ff) * 8
            value = int.from_bytes(self.read(slot, 8), 'little')
            if value & 3 != 3:
                raise ValueError(f'invalid descriptor at {slot:#x} for {va:#x}')
            table = value & ADDRESS_MASK
        return slot, table


def inventory(q):
    source = q / 'sptm-main-source-inventory'
    tables = q / 'sptm-main-source-tables'
    commit = q / 'sptm-main-source-commit'
    checks = read_json(source / 'C-v1/checks.json')
    products = read_json(source / 'C-v1/descriptor-products.json')
    producer = read_json(q / 'sptm-main-source-top/source-producer-original.json')
    base = read_json(source / 'input.json.gz')['fields']['phys_base']
    report = account(checks, products, producer['producer'], base,
                     tables / 'own-predecessor.json.gz', tables / 'target.json.gz',
                     commit / 'target.json.gz')
    report['software_slot'] = hex(producer['software_BootArgs_address'])
    return report


def account(checks, products, producer, base, initial_path, barrier_path, committed_path):
    loader_pa, size = producer['memory_map']['BootArgs']
    if size != PAGE or loader_pa + size != producer['top']:
        raise ValueError('unexpected loader BootArgs extent')
    root = int(checks['products']['root'], 16)
    meta = checks['root_metadata']
    root_pa = int(meta['physical'], 16)
    root_va = int(meta['virtual'], 16)
    dense = checks['stages'][0]['result']['metadata_physical']
    if dense + (root - base) // PAGE * 16 != root_pa:
        raise ValueError('root metadata location disagrees with dense index')
    records = {}
    for stage, path in (
        ('inventory', initial_path),
        ('first_dmb', barrier_path),
        ('commit', committed_path),
    ):
        memory = Snapshot(path)
        records[stage] = decode_root_record(
            memory.read(root_pa, 16), root_va, root_pa, meta['own_root_walk'])
    if records['inventory']['record'] != meta['record']:
        raise ValueError('inventory bytes disagree with original walk')

    owners = defaultdict(list)
    slots = set()
    mapped = set()
    visits = 0
    for row in products['rows']:
        pa, va, count, flags = struct.unpack_from('<QQII', bytes.fromhex(row['raw']), 16)
        if pa % PAGE or va % PAGE or pa + count * PAGE != row['end']:
            raise ValueError(f"malformed descriptor {row['name']}")
        for index in range(count):
            visits += 1
            page = pa + index * PAGE
            owner = dict(name=row['name'], index=index)
            owners[page].append(owner)
            if flags & 4:
                continue
            address = va + index * PAGE
            slot, physical = memory.leaf(root, address)
            if physical != page or slot in slots:
                raise ValueError(f'wrong PA or repeated slot for {address:#x}')
            owner.update(va=hex(address), leaf_slot=hex(slot))
            slots.add(slot)
            mapped.add(physical)

    duplicates = []
    for page, entries in owners.items():
        if len(entries) > 1:
            row_pa = dense + (page - base) // PAGE * 16
            duplicates.append(dict(physical=hex(page), owners=entries,
                                   final_metadata=memory.read(row_pa, 16).hex()))
    return dict(root_records=records, descriptor_visits=visits,
                distinct_descriptor_pages=len(owners), leaf_slots=len(slots),
                distinct_mapped_pages=len(mapped), duplicates=duplicates,
                loader_slot=hex(loader_pa), loader_slot_owners=owners.get(loader_pa, []),
                native_boot_admission=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('analysis_root', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    report = json.dumps(inventory(args.analysis_root), indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as stream:
            stream.write(report + '\n')
    print(report)
