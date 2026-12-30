"""Saved transaction -> metazone snapshots versus independent handwritten C.

Normal fixtures require stdlib and gcc only. --kernel additionally compares
the pure capacity arithmetic against original instructions in isolated Unicorn
registers. It never changes or executes a saved mounting scene.
"""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
LIVE = Path('../../sptm-boot-region-transition-live')
B = 0xfffffe0000000000
SM = C.c_ubyte*0x430
Page = C.c_ubyte*4096


class Config(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in ('nx_address', 'spaceman_address', 'data_address',
        'allocation_address', 'apfs_bytes_before', 'io_bytes_before')]
    _fields_ += [('mutex_thread_id', C.c_uint32), ('nx_flag_137', C.c_uint8), ('device_name', C.c_char*64)]


class Output(C.Structure):
    _fields_ = [('spaceman', SM), ('table', Page)]
    _fields_ += [(n, C.c_uint64) for n in ('reserved_blocks', 'start', 'middle', 'end',
        'apfs_bytes_after', 'io_bytes_after', 'setup_pc', 'argument_nx', 'argument_spaceman',
        'first_changed_chunk', 'last_changed_chunk')]
    _fields_ += [('message', C.c_char*256)]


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
        assert all(present), ('missing memory', hex(address), size)
        return bytes(result)

    def uint(self, a, n=8):
        return int.from_bytes(self.read(a, n), 'little')


def equal(actual, expected, label):
    assert len(actual) == len(expected)
    if actual != expected:
        at = next(i for i, (a, b) in enumerate(zip(actual, expected)) if a != b)
        raise AssertionError((label, hex(at), actual[at:at+16].hex(), expected[at:at+16].hex()))
    return len(actual)


def windows(before, after):
    result = []
    for i, (a, b) in enumerate(zip(before, after)):
        if a != b:
            if result and result[-1][1] == i:
                result[-1][1] += 1
            else:
                result.append([i, i+1])
    return [[hex(a), hex(b)] for a, b in result]


def replay(lib, root, name):
    first = root/'apfs-nx-transaction'/name/'target.json.gz'
    last = root/'apfs-nx-metazone'/name/'target.json.gz'
    source, target = Snapshot(first), Snapshot(last)
    assert source.case['entry'] == B+0xa7ed8ac and target.case['entry'] == B+0xa7cf214
    nx = source.case['registers'][24]
    sm = source.uint(nx+0xe0)
    data = source.uint(sm+0xc0)
    count, chunk_address = source.uint(data+0x38), source.uint(sm+0x3d0)
    raw_sm, raw_data = source.read(sm, 0x430), source.read(data, 4096)
    initial = [source.uint(chunk_address+i*4, 4) for i in range(count)]
    chunks = (C.c_uint32*count)(*initial)
    result_chunks = (C.c_uint32*count)()
    config = Config(nx, sm, data, B+0x1db40000,
        source.uint(B+0xae14de0), source.uint(B+0xaba38a8),
        source.uint(source.case['architecture']['tpidr_el1']+0x4a0, 4),
        source.uint(nx+0x137, 1))
    name_address = source.uint(source.uint(nx+0xc8)+0x560)
    device = bytearray()
    while source.uint(name_address+len(device), 1):
        device.append(source.uint(name_address+len(device), 1))
    config.device_name = bytes(device)
    sm_input, data_input, seed = SM.from_buffer_copy(raw_sm), Page.from_buffer_copy(raw_data), Page()
    out = Output()
    status = lib.apfs_nx_metazone_initialize(C.byref(config), sm_input, data_input, seed,
        chunks, count, C.byref(out), result_chunks, count)
    assert status == 0, status
    assert bytes(sm_input) == raw_sm and bytes(data_input) == raw_data and list(chunks) == initial
    expected_sm = target.read(sm, 0x430)
    matched = equal(bytes(out.spaceman), expected_sm, 'entire spaceman')
    matched += equal(bytes(out.table), target.read(config.allocation_address, 4096), 'new raw table')
    matched += equal(bytes(result_chunks), target.read(chunk_address, count*4), 'all chunk words')
    matched += equal(raw_data, target.read(data, 4096), 'unchanged on-disk spaceman block')
    changed = [i for i in range(count) if result_chunks[i] != initial[i]]
    assert changed == [48, 49, 50, 51, 52]
    assert out.reserved_blocks == 131072
    assert [out.start, out.middle, out.end] == [1577472, 1643008, 1708544]
    assert [out.apfs_bytes_after-config.apfs_bytes_before, out.io_bytes_after-config.io_bytes_before] == [4096, 4096]
    assert target.uint(B+0xae14de0) == out.apfs_bytes_after
    assert target.uint(B+0xaba38a8) == out.io_bytes_after
    assert [out.argument_nx, out.argument_spaceman] == target.case['registers'][:2]
    assert out.setup_pc == target.case['entry']
    size = target.uint(B+0xab35ba0+8, 4)
    log = target.read(B+0xab9c23c, size)
    assert log.endswith(bytes(out.message)), (log[-256:], bytes(out.message))
    slots = [int.from_bytes(bytes(out.spaceman)[0x2d0+i*32:0x2d8+i*32], 'little') for i in range(4)]
    assert slots == [data+0x158+i*0x88 for i in range(4)]
    return dict(input=str(first), expected=str(last), spaceman=hex(sm),
        compared_bytes=matched, entire_spaceman_bytes=0x430, data_bytes=4096,
        allocation=hex(config.allocation_address), allocation_bytes=4096,
        reserved_blocks=out.reserved_blocks, boundaries=[out.start, out.middle, out.end],
        changed_chunks=changed, changed_spaceman_windows=windows(raw_sm, expected_sm),
        slot_descriptors=list(map(hex, slots)), message=bytes(out.message).decode(),
        mutex_owner=config.mutex_thread_id, setup_pc=hex(out.setup_pc),
        input_images_unchanged=True)


def arithmetic(lib, kernel):
    if kernel is None:
        return dict(executed=False, reason='--kernel enables isolated original arithmetic checks')
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X11
    from unicorn.arm64_const import UC_ARM64_REG_X22, UC_ARM64_REG_X26, UC_ARM64_REG_PC
    from apfs_name_select_check import KC
    k = KC(kernel)
    entry, end = B+0xa76b0c0, B+0xa76b1f0
    raw = b''.join(k.word(pc)[0] for pc in range(entry, end, 4))
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(entry & ~4095, 4096)
    uc.mem_write(entry, raw)
    stops = {B+0xa76b0ec, B+0xa76b2fc}

    def hook(machine, pc, size, opaque):
        if pc in stops:
            machine.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook)
    rows = []
    for block_size in (4096, 8192, 16384):
        totals = {0, 1, ((1 << 64)-1)//block_size+1}
        for boundary in (6 << 30, 16 << 30, 64 << 30, 128 << 30, 256 << 30, 4 << 40,
                         (block_size >> 12)*(6 << 30)):
            totals.update(boundary//block_size+d for d in (-1, 0, 1))
        for total in sorted(totals):
            uc.reg_write(UC_ARM64_REG_X9, block_size)
            uc.reg_write(UC_ARM64_REG_X22, total)
            uc.reg_write(UC_ARM64_REG_X26, 1 << 42)
            uc.reg_write(UC_ARM64_REG_X10, 0)
            uc.emu_start(entry, end, count=256)
            pc = uc.reg_read(UC_ARM64_REG_PC)
            assert pc == end or pc in stops, hex(pc)
            original = uc.reg_read(UC_ARM64_REG_X10) if pc == end else 0
            actual = lib.apfs_nx_metazone_blocks(total, block_size)
            assert actual == original, (block_size, total, actual, original)
            if pc == end:
                assert uc.reg_read(UC_ARM64_REG_X11) == (total-actual) % (1 << 64)
                assert uc.reg_read(UC_ARM64_REG_X9) == (total-actual+actual//2) % (1 << 64)
            rows.append(dict(block_size=block_size, total_blocks=total, reserved_blocks=actual,
                             original_stop=hex(pc)))
    return dict(executed=True, original_span=[hex(entry), hex(end)],
                cases=len(rows), rows=rows, saved_mount_scene_executed=False)


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix='apfs-metazone-') as folder:
        so = Path(folder)/'metazone.so'
        subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
            '-shared', '-fPIC', str(HERE/'apfs_nx_metazone.c'), '-o', str(so)], check=True)
        lib = C.CDLL(str(so))
        lib.apfs_nx_metazone_blocks.argtypes = [C.c_uint64, C.c_uint32]
        lib.apfs_nx_metazone_blocks.restype = C.c_uint64
        lib.apfs_nx_metazone_initialize.argtypes = [C.POINTER(Config), C.POINTER(C.c_ubyte),
            C.POINTER(C.c_ubyte), C.POINTER(C.c_ubyte), C.POINTER(C.c_uint32), C.c_size_t,
            C.POINTER(Output), C.POINTER(C.c_uint32), C.c_size_t]
        lib.apfs_nx_metazone_initialize.restype = C.c_int
        reports = {name: replay(lib, args.parent, name) for name in ('vm', '8g')}
        numbers = arithmetic(lib, args.kernel)
    result = dict(status='PASS_APFS_NX_METAZONE_REFERENCE', reports=reports, arithmetic=numbers,
        implementation='independent portable handwritten C; complete spaceman and chunk output images',
        source_logic='A76B074..A76B314, A76ABA4..A76B054; normal attached single-device empty descriptors',
        allocation_input='declared new 4096-byte raw slot at B+1DB40000 and zero seed, matching replenish',
        excluded=['NX lookup and object lifetime primitive internals', 'allocator magazine/tag/zone metadata',
            'contended locking, logging timestamps and message-buffer side effects',
            'snapshot/fusion and existing nonempty descriptor paths', 'live stack, scratch registers and PAC'],
        hardware_input=False, network_input=False, saved_mount_scene_executed=False)
    (args.output/'compact.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    for name, row in reports.items():
        print(name, row['reserved_blocks'], row['boundaries'], row['changed_chunks'], row['compared_bytes'], flush=True)
    print('arithmetic original/C cases:', numbers.get('cases', 0), flush=True)
    print(result['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE)
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-metazone-reference')
    p.add_argument('--kernel', type=Path, help='optional KC for isolated arithmetic boundary checks')
    run(p.parse_args())
