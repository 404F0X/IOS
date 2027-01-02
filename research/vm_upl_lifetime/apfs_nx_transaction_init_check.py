"""Compare standalone handwritten transaction initialization with saved runs.

Only stdlib and gcc are required. The indices target supplies header bytes,
caller indices, counters and the two old free data slots. New typed magazines
and six zero-initialized data slots are explicit allocation inputs. Expected
transaction/node bytes never enter the C model. No instruction execution,
kernel image, parent check, network or device is used at runtime.
"""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
LIVE = Path('../../sptm-boot-region-transition-live')
B = 0xfffffe0000000000
Page, Tx, Node = C.c_ubyte*4096, C.c_ubyte*232, C.c_ubyte*144
Seed = Page*8


class Config(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in ('nx_address', 'requested_xid', 'apfs_bytes_before', 'io_bytes_before')]
    _fields_ += [(n, C.c_uint64*8) for n in ('transaction_slots', 'node_slots', 'data_slots')]
    _fields_ += [(n, C.c_uint32) for n in ('transaction_count', 'node_count', 'data_count',
        'group_bits', 'group_mutex_count', 'stable_descriptor', 'stable_data')]
    _fields_ += [(n, C.c_uint8) for n in ('read_only', 'nx_flag_130', 'nx_flag_131')]


class Output(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in ('transaction_address', 'output_slot_address', 'output_slot_value')]
    _fields_ += [('node_addresses', C.c_uint64*4), ('buffer_addresses', C.c_uint64*8)]
    _fields_ += [('apfs_bytes_after', C.c_uint64), ('io_bytes_after', C.c_uint64)]
    _fields_ += [(n, C.c_uint32) for n in ('group_mutex_count_after', 'transaction_remaining', 'node_remaining', 'data_remaining')]
    _fields_ += [('returned', Tx), ('published', Tx), ('nodes', Node*4), ('buffers', Seed)]


class Snapshot:
    def __init__(self, path):
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            self.case = json.load(f)
        self.spans = [(p['address'], bytes.fromhex(p['data'])) for p in self.case['blocks']]

    def read(self, address, size):
        result, present = bytearray(size), bytearray(size)
        for start, raw in self.spans:
            lo, hi = max(address, start), min(address+size, start+len(raw))
            if hi > lo:
                result[lo-address:hi-address] = raw[lo-start:hi-start]
                present[lo-address:hi-address] = b'\1'*(hi-lo)
        assert all(present), ('missing saved memory', hex(address), size)
        return bytes(result)

    def uint(self, address, size=8):
        return int.from_bytes(self.read(address, size), 'little')


def uint(raw, offset, size=8):
    return int.from_bytes(raw[offset:offset+size], 'little')


def compare(actual, expected, label):
    if actual != expected:
        i = next(i for i, (a, b) in enumerate(zip(actual, expected)) if a != b)
        raise AssertionError((label, hex(i), actual[i:i+16].hex(), expected[i:i+16].hex()))
    return len(actual)


def invoke(lib, config, header, seed, expected=0):
    page = Page.from_buffer_copy(header)
    storage = (C.c_ubyte*(C.sizeof(Output)+8))()
    C.memset(storage, 0xa5, C.sizeof(storage))
    pointer = C.cast(storage, C.POINTER(Output))
    before = bytes(config), bytes(page), bytes(seed)
    status = lib.apfs_nx_transaction_init(C.byref(config), page, seed, pointer)
    assert status == expected, (status, expected)
    assert (bytes(config), bytes(page), bytes(seed)) == before
    assert bytes(storage)[-8:] == b'\xa5'*8
    if status:
        assert bytes(storage) == b'\xa5'*C.sizeof(storage)
        return None
    return Output.from_buffer_copy(bytes(storage)[:C.sizeof(Output)])


def controls(lib, config, header, seed):
    rows = []
    for name, field, value, code in (
            ('no transaction stock', 'transaction_count', 0, 12),
            ('short node stock', 'node_count', 3, 12),
            ('short buffer stock', 'data_count', 7, 12),
            ('oversized magazine', 'node_count', 9, 22),
            ('readonly outside scope', 'read_only', 1, 45),
            ('caller mode outside scope', 'nx_flag_131', 1, 45),
            ('group reference outside scope', 'group_bits', 1 << 31, 45),
            ('APFS counter overflow', 'apfs_bytes_before', (1 << 64)-1, 22)):
        changed = Config.from_buffer_copy(config)
        setattr(changed, field, value)
        invoke(lib, changed, header, seed, code)
        rows.append(name)
    other = bytearray(header)
    other[0x24:0x28] = (8192).to_bytes(4, 'little')
    invoke(lib, config, bytes(other), seed, 45)
    rows.append('non-4096 block size')

    # Change every allocation address, the XID, both stable indices, mutex
    # attributes, header geometry and raw page contents independently.
    relocated = Config.from_buffer_copy(config)
    relocated.nx_address = 0x100000
    relocated.requested_xid = 0x1234
    relocated.group_bits = 0x10
    relocated.stable_descriptor, relocated.stable_data = 7, 11
    for field, base in (('transaction_slots', 0x200000), ('node_slots', 0x300000), ('data_slots', 0x400000)):
        for i in range(8):
            getattr(relocated, field)[i] = base+i*0x4000
    geometry = bytearray(header)
    for at, value in ((0x68, 0x80000011), (0x6c, 0x80000222),
                      (0x80, 0x80000033), (0x84, 0x12345678)):
        geometry[at:at+4] = value.to_bytes(4, 'little')
    patterns = Seed(*(Page.from_buffer_copy(bytes([i+1])*4096) for i in range(8)))
    out = invoke(lib, relocated, bytes(geometry), patterns)
    assert out.transaction_address == 0x21c000 and out.output_slot_address == 0x1000d8
    assert uint(out.returned, 0x10) == 0x1234
    assert uint(out.returned, 4, 4) == 0x10
    assert [uint(out.returned, off, 4) for off in (0x28, 0x2c, 0x30, 0x34)] == [17, 546, 0x80000033, 0x12345678]
    assert [uint(out.published, off, 4) for off in (0x38, 0x3c)] == [7, 11]
    for i in range(4):
        assert out.node_addresses[i] == 0x300000+(7-i)*0x4000
        assert uint(out.nodes[i], 8) == (out.node_addresses[i-1] if i else out.transaction_address+0x40)
        assert uint(out.nodes[i], 0) == (out.node_addresses[i+1] if i < 3 else 0)
    for i in range(8):
        assert out.buffer_addresses[i] == 0x400000+(7-i)*0x4000
        assert bytes(out.buffers[i]) == bytes([8-i])*4096
    return dict(rejected_without_mutation=rows, relocated_addresses=True,
        varied_header_xid_indices_and_mutex_bits=True,
        raw_allocator_contents_preserved_in_lifo_order=True)


def replay(lib, parent, output, name):
    input_path = parent/'apfs-nx-indices'/name/'target.json.gz'
    source = Snapshot(input_path)
    returned = Snapshot(parent/'apfs-nx-transaction'/name/'returned-target.json.gz')
    published = Snapshot(parent/'apfs-nx-transaction'/name/'target.json.gz')
    x, sp = source.case['registers'], source.case['sp']
    nx = x[0]
    header_address = source.uint(nx+0xc0)
    header = source.read(header_address, 4096)
    group = source.uint(B+0xae14ce8)
    config = Config()
    config.nx_address, config.requested_xid = nx, x[1]
    config.apfs_bytes_before, config.io_bytes_before = source.uint(B+0xae14de0), source.uint(B+0xaba38a8)
    config.group_bits, config.group_mutex_count = source.uint(group+4, 4), source.uint(group+16, 4)
    config.stable_descriptor, config.stable_data = source.uint(sp+0x70, 4), source.uint(sp+0x68, 4)
    config.read_only, config.nx_flag_130, config.nx_flag_131 = [source.uint(nx+at, 1) for at in (0x12b, 0x130, 0x131)]
    for i in range(8):
        config.transaction_slots[i] = B+0x1da80000+i*0x4000
        config.node_slots[i] = B+0x1dac0000+i*0x4000
    # Reproduce the declared normal inventory: retain the two old raw slots,
    # then append six fresh zero pages. This is allocation input, not output.
    data_zone = B+0xab60f40+655*0xc0
    cache = source.uint(data_zone+0x40)
    slots, used = source.uint(cache+8), source.uint(cache+4, 2)
    assert used == 2
    seeds = Seed()
    for i in range(used):
        config.data_slots[i] = source.uint(slots+i*8)
        seeds[i] = Page.from_buffer_copy(source.read(config.data_slots[i], 4096))
    for i in range(6):
        config.data_slots[used+i] = B+0x1db00000+i*0x4000
    config.transaction_count = config.node_count = config.data_count = 8
    out = invoke(lib, config, header, seeds)
    matched = compare(bytes(out.returned), returned.read(out.transaction_address, 232), 'returned transaction')
    matched += compare(bytes(out.published), published.read(out.transaction_address, 232), 'published transaction')
    for expected in (returned, published):
        assert expected.uint(out.output_slot_address) == out.output_slot_value
        assert expected.uint(B+0xae14de0) == out.apfs_bytes_after
        assert expected.uint(B+0xaba38a8) == out.io_bytes_after
        assert expected.uint(group+16, 4) == out.group_mutex_count_after
        for i in range(4):
            matched += compare(bytes(out.nodes[i]), expected.read(out.node_addresses[i], 144), 'node')
        for i in range(8):
            matched += compare(bytes(out.buffers[i]), expected.read(out.buffer_addresses[i], 4096), 'buffer')
    assert [out.transaction_remaining, out.node_remaining, out.data_remaining] == [7, 4, 0]
    for index, count in ((685, out.transaction_remaining), (686, out.node_remaining), (655, out.data_remaining)):
        magazine = published.uint(B+0xab60f40+index*0xc0+0x40)
        assert published.uint(magazine+4, 2) == count
    limits = controls(lib, config, header, seeds)
    root = output/name
    root.mkdir(parents=True, exist_ok=True)
    (root/'returned.bin').write_bytes(out.returned)
    (root/'published.bin').write_bytes(out.published)
    for i in range(4):
        (root/f'node-{i}.bin').write_bytes(out.nodes[i])
    for i in range(8):
        (root/f'buffer-{i}.bin').write_bytes(out.buffers[i])
    return dict(input=str(input_path), transaction=hex(out.transaction_address), xid=x[1],
        nodes=[hex(a) for a in out.node_addresses], buffers=[hex(a) for a in out.buffer_addresses],
        capacity=uint(out.returned, 0x24, 4),
        returned_geometry=[uint(out.returned, at, 4) for at in range(0x28, 0x40, 4)],
        published_stable_indices=[uint(out.published, at, 4) for at in (0x38, 0x3c)],
        apfs_bytes_delta=out.apfs_bytes_after-config.apfs_bytes_before,
        io_bytes_delta=out.io_bytes_after-config.io_bytes_before,
        mutex_group_delta=out.group_mutex_count_after-config.group_mutex_count,
        magazine_remaining=[out.transaction_remaining, out.node_remaining, out.data_remaining],
        compared_bytes=matched, whole_transaction_node_and_buffer_images=True, controls=limits)


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve()/'apfs_nx_transaction_init.so'
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
        '-shared', '-fPIC', str(HERE/'apfs_nx_transaction_init.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    lib.apfs_nx_transaction_init.argtypes = [C.POINTER(Config), C.POINTER(C.c_ubyte),
        C.POINTER(Page), C.POINTER(Output)]
    lib.apfs_nx_transaction_init.restype = C.c_int
    reports = {name: replay(lib, args.parent, args.output, name) for name in ('vm', '8g')}
    report = dict(status='PASS_APFS_NX_TRANSACTION_INIT', reports=reports,
        implementation='independent handwritten C; caller-owned allocation inventory and page images',
        scope='normal writable new transaction and stable-index handoff; four nodes, eight 4096-byte raw buffers',
        source_logic='A80C1FC -> A80C334 -> A7ED6A8 -> A7ED8AC',
        accounting='APFS bytes, raw I/O bytes, mutex group count and magazine consumption',
        excluded=['allocator zone/tag/VM internals and detailed allocator statistics',
            'failed allocation cleanup, readonly/mode branches and group-reference slow path',
            'native mutex ownership/waiting and real mounted state'],
        raw_buffer_policy='preserve caller inventory contents; the actual raw allocator here does not zero pages',
        hardware_input=False, network_input=False, executable_oracle=False)
    (args.output/'compact.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    for name, r in reports.items():
        print(name, 'xid', r['xid'], 'deltas', [r['apfs_bytes_delta'], r['io_bytes_delta']],
            'stable', r['published_stable_indices'], 'matched_bytes', r['compared_bytes'], flush=True)
    print(report['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE)
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-transaction-init')
    run(p.parse_args())
