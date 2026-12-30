"""Check independent handwritten C ephemeral-object reads on saved APFS data.

No parent check, instruction interpreter, network, device, or kernel state is
used. Real inputs are the saved descriptor ring and 8866..8874.block files.
Synthetic branch fixtures stay in memory and are labelled separately.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
LIVE = Path('../../sptm-boot-region-transition-live')
BS, MAX_RECORDS = 4096, (4096-40)//40
SENTINEL = 0xa5a5a5a5a5a5a5a5
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p)


class Record(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in ('fs_oid', 'oid', 'physical_block', 'xid', 'checksum')]
    _fields_ += [(n, C.c_uint32) for n in ('type', 'subtype', 'bytes', 'map_index', 'ring_index', 'reserved')]
    _fields_ += [('data', C.c_ubyte*BS)]


class Metadata(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in ('checkpoint_xid', 'container_blocks',
        'checkpoint_map', 'checkpoint_nxsb', 'data_base')]
    _fields_ += [(n, C.c_uint32) for n in ('descriptor_blocks', 'descriptor_index',
        'data_blocks', 'data_start', 'data_active', 'record_count', 'map_flags')]


def uint(raw, offset, size=8):
    return int.from_bytes(raw[offset:offset+size], 'little')


def put(raw, offset, value, size=8):
    raw[offset:offset+size] = value.to_bytes(size, 'little')


def checksum(raw):
    raw = bytearray(raw)
    a = b = 0
    mod = (1 << 32)-1
    for i in range(8, BS, 4):
        a = (a+uint(raw, i, 4)) % mod
        b = (b+a) % mod
    lo = mod-(a+b) % mod
    hi = mod-(a+lo) % mod
    put(raw, 0, hi << 32 | lo)
    return bytes(raw)


def changed(raw, offset, value, size=8):
    out = bytearray(raw)
    put(out, offset, value, size)
    return checksum(out)


def invoke(lib, nx, blocks, capacity=MAX_RECORDS, missing=None, expected=0):
    reads = []
    @Read
    def read(_context, physical, target):
        reads.append(physical)
        if physical == missing or physical not in blocks:
            return 0
        assert len(blocks[physical]) == BS
        C.memmove(target, blocks[physical], BS)
        return 1
    source = (C.c_ubyte*BS).from_buffer_copy(nx)
    records = (Record*(MAX_RECORDS+1))()
    metadata = Metadata()
    last = C.c_uint64(SENTINEL)
    C.memset(records, 0xa5, C.sizeof(records))
    C.memset(C.byref(metadata), 0xa5, C.sizeof(metadata))
    status = lib.apfs_nx_ephemeral_load(read, None, source, records, capacity,
        C.byref(metadata), C.byref(last))
    assert status == expected, (status, expected, reads)
    assert bytes(source) == nx
    assert last.value == (reads[-1] if reads else SENTINEL)
    row = dict(status=status, reads=reads,
        last_block=last.value if reads else None, output_bounds_preserved=True)
    if status:
        assert bytes(records) == b'\xa5'*C.sizeof(records)
        assert bytes(metadata) == b'\xa5'*C.sizeof(metadata)
        row['outputs_unchanged'] = True
        return row, []
    count = metadata.record_count
    tail = bytes(records)[count*C.sizeof(Record):]
    assert tail == b'\xa5'*len(tail)
    row['metadata'] = {n: getattr(metadata, n) for n, _ in Metadata._fields_}
    row['records'] = [{n: getattr(records[i], n) for n, _ in Record._fields_[:-1]}
                      for i in range(count)]
    data = [bytes(records[i].data) for i in range(count)]
    return row, data


def replay(lib, ring, blocks, output):
    reports = {}
    for slot in (0, 2):
        nx = ring[(slot+1)*BS:(slot+2)*BS]
        xid = uint(nx, 16)
        base, count = uint(nx, 0x78), uint(nx, 0x6c, 4)
        first, active = uint(nx, 0x90, 4), uint(nx, 0x94, 4)
        cmap = uint(nx, 0x70)+uint(nx, 0x88, 4)
        row, objects = invoke(lib, nx, blocks)
        assert row['reads'] == [cmap]+[base+(first+i) % count for i in range(active)]
        m = row['metadata']
        assert m == dict(checkpoint_xid=xid, container_blocks=uint(nx, 40),
            checkpoint_map=cmap, checkpoint_nxsb=uint(nx, 0x70)+slot+1,
            data_base=base, descriptor_blocks=uint(nx, 0x68, 4), descriptor_index=slot,
            data_blocks=count, data_start=first, data_active=active,
            record_count=4+slot//2, map_flags=1)
        raw_map = blocks[cmap]
        for i, (record, data) in enumerate(zip(row['records'], objects)):
            at = 40+i*40
            expected = dict(fs_oid=uint(raw_map, at+16), oid=uint(raw_map, at+24),
                physical_block=uint(raw_map, at+32), xid=uint(data, 16), checksum=uint(data, 0),
                type=uint(raw_map, at, 4), subtype=uint(raw_map, at+4, 4),
                bytes=uint(raw_map, at+8, 4), map_index=i, ring_index=first+i, reserved=0)
            assert record == expected
            assert data == blocks[record['physical_block']]
        root = output/str(xid)
        root.mkdir(parents=True, exist_ok=True)
        for record, data in zip(row['records'], objects):
            (root/f"{record['physical_block']}.block").write_bytes(data)
        row['object_bytes_compared'] = len(objects)*BS
        reports[str(xid)] = row
        print('xid', xid, 'objects', len(objects), 'reads', row['reads'], flush=True)
    return reports


def branches(lib, ring, blocks):
    nx = ring[3*BS:4*BS]
    cmap = uint(nx, 0x70)+uint(nx, 0x88, 4)
    raw_map = blocks[cmap]
    first_object = uint(raw_map, 40+32)
    cases = {}
    def case(name, expected, modified=None, nx_input=None, capacity=MAX_RECORDS, missing=None):
        row, data = invoke(lib, nx_input or nx, modified or blocks,
            capacity, missing, expected)
        cases[name] = row
        return row, data

    # Every real object can fail after earlier records have already been
    # staged; none of that staged output may escape on error.
    for slot in (0, 2):
        nx_input = ring[(slot+1)*BS:(slot+2)*BS]
        for i in range(uint(nx_input, 0x94, 4)):
            physical = uint(nx_input, 0x78)+uint(nx_input, 0x90, 4)+i
            case(f'missing_{uint(nx_input,16)}_object_{i}', 1, nx_input=nx_input, missing=physical)
    case('missing_map', 1, missing=cmap)
    capacity, _ = case('short_record_capacity', 5, capacity=4)
    assert capacity['reads'] == [cmap]
    corrupt = bytearray(nx)
    corrupt[-1] ^= 1
    before_io, _ = case('bad_nx_checksum', 2, nx_input=bytes(corrupt))
    assert before_io['reads'] == []

    def replacement(physical, raw):
        return dict(blocks, **{}) | {physical: raw}
    bad_map = bytearray(raw_map)
    bad_map[-1] ^= 1
    case('bad_map_checksum', 2, replacement(cmap, bytes(bad_map)))
    case('wrong_map_xid', 3, replacement(cmap, changed(raw_map, 16, uint(nx, 16)+1)))
    case('multi_map_outside_scope', 4, replacement(cmap, changed(raw_map, 32, 0, 4)))
    case('duplicate_data_address', 3, replacement(cmap, changed(raw_map, 80+32, first_object)))
    case('duplicate_fs_oid_identity', 3, replacement(cmap, changed(raw_map, 80+24, uint(raw_map, 40+24))))
    bad_object = bytearray(blocks[first_object])
    bad_object[-1] ^= 1
    case('bad_object_checksum', 2, replacement(first_object, bytes(bad_object)))
    for name, offset, value, size in (
            ('wrong_object_oid', 8, 999, 8), ('future_object_xid', 16, 424, 8),
            ('zero_object_xid', 16, 0, 8), ('wrong_object_subtype', 28, 99, 4),
            ('wrong_object_type', 24, 0x80000005, 4)):
        case(name, 3, replacement(first_object, changed(blocks[first_object], offset, value, size)))
    inherited, _ = case('inherited_object_xid_fixture', 0,
        replacement(first_object, changed(blocks[first_object], 16, 422)))
    assert inherited['records'][0]['xid'] == 422

    # Reverse the mapping table and wrap the data-ring active interval.
    # Original object bytes are unchanged; only synthetic NX/map geometry
    # is edited in memory, with freshly computed fixture checksums.
    count = uint(nx, 0x6c, 4)
    start = count-2
    wrapped_nx = bytearray(nx)
    put(wrapped_nx, 0x90, start, 4)
    put(wrapped_nx, 0x84, (start+5) % count, 4)
    wrapped_map = bytearray(raw_map)
    wrapped_blocks = {}
    addresses = []
    payloads = []
    entries = []
    for i in range(5):
        entry = bytearray(raw_map[40+i*40:80+i*40])
        old_address = uint(entry, 32)
        new_address = uint(nx, 0x78)+(start+i) % count
        put(entry, 32, new_address)
        entries.append(entry)
        addresses.append(new_address)
        payloads.append(blocks[old_address])
        wrapped_blocks[new_address] = blocks[old_address]
    wrapped_map[40:240] = b''.join(reversed(entries))
    wrapped_blocks[cmap] = checksum(wrapped_map)
    wrapped, actual = case('wrapped_ring_with_reversed_map_fixture', 0,
        wrapped_blocks, checksum(wrapped_nx))
    assert wrapped['reads'] == [cmap]+addresses
    assert [r['map_index'] for r in wrapped['records']] == [4, 3, 2, 1, 0]
    assert actual == payloads
    return cases


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve()/'apfs_nx_ephemeral.so'
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
        '-shared', '-fPIC', str(HERE/'apfs_nx_ephemeral.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    lib.apfs_nx_ephemeral_load.argtypes = [Read, C.c_void_p, C.c_void_p,
        C.POINTER(Record), C.c_size_t, C.POINTER(Metadata), C.POINTER(C.c_uint64)]
    lib.apfs_nx_ephemeral_load.restype = C.c_int
    ring = args.ring.read_bytes()
    blocks = {int(p.stem): p.read_bytes() for p in args.blocks.glob('*.block')}
    assert all(len(raw) == BS for raw in blocks.values())
    descriptor_base = uint(ring[BS:2*BS], 0x70)
    blocks.update({descriptor_base+i: ring[i*BS:(i+1)*BS] for i in range(len(ring)//BS)})
    reports = replay(lib, ring, blocks, args.output)
    controls = branches(lib, ring, blocks)
    report = dict(status='PASS_APFS_NX_EPHEMERAL_C', reports=reports,
        branches=controls, branch_count=len(controls),
        implementation='handwritten C and physical read callback; no instruction execution',
        real_sources=[str(args.ring), str(args.blocks/'*.block')],
        real_object_bytes_compared=sum(r['object_bytes_compared'] for r in reports.values()),
        scope='single flat checkpoint map, one-block ephemeral objects, complete active data interval',
        transaction_rule='nonzero object XID <= checkpoint XID; real inputs have exact 422/423 matches',
        output='ordered metadata records and all original 4096-byte object payloads',
        state_boundary='caller-owned read-only model; kernel nx/cache, live mount state and payload callback execution are not created',
        synthetic_fixtures='branch changes are in memory only; original input files remain unchanged',
        allocation='temporary bounded staging array, at most 101 records; outputs commit only on success',
        hardware_input=False, network_input=False)
    (args.output/'compact.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(report['status'], 'compared_object_bytes', report['real_object_bytes_compared'],
          'branch_cases', len(controls), flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ring', type=Path, default=LIVE/'apfs-nx-ring'/'21G101-descriptors.bin')
    p.add_argument('--blocks', type=Path, default=LIVE/'apfs-nx-ephemeral')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-ephemeral-c')
    run(p.parse_args())
