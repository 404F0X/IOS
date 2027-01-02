"""Compare handwritten spaceman range registrations with saved page states.

Input is the volume-map target's actual spaceman page and three-entry leaf.
The two spaceman target pages are expected bytes only. No parent check,
instruction execution, network, hardware or kernel image is used at runtime.
"""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
LIVE = Path('../../sptm-boot-region-transition-live')
Page = C.c_ubyte*4096


class Output(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in ('bitmap_start', 'bitmap_count',
        'pool_start', 'pool_count', 'pool_count_argument', 'pool_raw_count')]
    _fields_ += [(n, C.c_uint32) for n in ('bitmap_raw_count', 'bitmap_is_tree',
        'pool_is_tree', 'completed')]
    _fields_ += [('bitmap_result', C.c_int32), ('pool_result', C.c_int32),
                ('after_bitmap', Page), ('after_pool', Page)]


class Snapshot:
    def __init__(self, path):
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            self.case = json.load(f)
        self.spans = [(p['address'], bytes.fromhex(p['data'])) for p in self.case['blocks']]

    def read(self, address, size):
        out, present = bytearray(size), bytearray(size)
        for start, raw in self.spans:
            lo, hi = max(address, start), min(address+size, start+len(raw))
            if hi > lo:
                out[lo-address:hi-address] = raw[lo-start:hi-start]
                present[lo-address:hi-address] = b'\1'*(hi-lo)
        assert all(present), ('missing saved memory', hex(address), size)
        return bytes(out)

    def uint(self, address, size=8):
        return int.from_bytes(self.read(address, size), 'little')


def uint(raw, at, size=8):
    return int.from_bytes(raw[at:at+size], 'little')


def changed(raw, at, value, size=8):
    result = bytearray(raw)
    result[at:at+size] = value.to_bytes(size, 'little')
    return bytes(result)


def invoke(lib, sm, blocks, original, expected=0):
    source, leaf = Page.from_buffer_copy(sm), Page.from_buffer_copy(original)
    storage = (C.c_ubyte*(C.sizeof(Output)+8))()
    C.memset(storage, 0xa5, C.sizeof(storage))
    pointer = C.cast(storage, C.POINTER(Output))
    status = lib.apfs_nx_spaceman_ranges_apply(source, blocks, leaf, pointer)
    assert status == expected, (status, expected)
    assert bytes(source) == sm and bytes(leaf) == original
    assert bytes(storage)[-8:] == b'\xa5'*8
    result = Output.from_buffer_copy(bytes(storage)[:C.sizeof(Output)])
    if blocks == 0:
        assert bytes(storage) == b'\xa5'*C.sizeof(storage)
        return None
    return result


def fields(out):
    return {n: getattr(out, n) for n, _ in Output._fields_[:-2]}


def entries(raw):
    result = []
    for i in range(uint(raw, 36, 4)):
        back = uint(raw, 56+i*4+2, 2)
        at = 4096-40-back
        result.append([uint(raw, at), uint(raw, at+8)])
    return result


def compare(actual, expected, label):
    if actual != expected:
        i = next(i for i, (a, b) in enumerate(zip(actual, expected)) if a != b)
        raise AssertionError((label, hex(i), actual[i:i+16].hex(), expected[i:i+16].hex()))


def controls(lib, sm, blocks, leaf, expected):
    cases = {}
    def case(name, raw, status, completed):
        out = invoke(lib, raw, blocks, leaf, status)
        assert out.completed == completed
        if completed == 0:
            assert bytes(out.after_bitmap) == bytes(out.after_pool) == leaf
        elif completed == 1:
            assert bytes(out.after_bitmap) == bytes(out.after_pool) == bytes(expected.after_bitmap)
        cases[name] = dict(status=status, **fields(out))
        return out
    case('bitmap_tree_scope', changed(sm, 0xa4, uint(sm, 0xa4, 4) | (1 << 31), 4), 45, 0)
    case('pool_tree_scope_preserves_bitmap', changed(sm, 0x98, uint(sm, 0x98) | (1 << 63)), 45, 1)
    case('bitmap_overlap', changed(changed(sm, 0xa8, 0), 0xa4, 1, 4), 17, 0)
    case('pool_overlap_preserves_bitmap', changed(changed(sm, 0xb0, expected.bitmap_start), 0x98, 1), 17, 1)
    case('bitmap_zero_count', changed(sm, 0xa4, 0, 4), 22, 0)
    case('pool_zero_count_preserves_bitmap', changed(sm, 0x98, 0), 22, 1)
    case('pool_bit31_becomes_zero_in_flat_helper', changed(sm, 0x98, 1 << 31), 22, 1)
    masked = invoke(lib, changed(sm, 0x98, (1 << 32) | expected.pool_count), blocks, leaf)
    assert masked.pool_count_argument == (1 << 32) | expected.pool_count
    assert bytes(masked.after_bitmap) == bytes(expected.after_bitmap)
    assert bytes(masked.after_pool) == bytes(expected.after_pool)
    cases['pool_flat_helper_masks_low31'] = dict(status=0, **fields(masked))
    relocated = changed(changed(sm, 0xa8, 100), 0xb0, 200)
    out = invoke(lib, relocated, blocks, leaf)
    assert out.bitmap_start == 100 and out.pool_start == 200
    assert [100, expected.bitmap_count] in entries(bytes(out.after_pool))
    assert [200, expected.pool_count] in entries(bytes(out.after_pool))
    cases['caller_page_addresses_vary'] = dict(status=0, **fields(out))
    invoke(lib, sm, 0, leaf, 22)
    sentinel = Output()
    C.memset(C.byref(sentinel), 0xa5, C.sizeof(sentinel))
    before = bytes(sentinel)
    page = Page.from_buffer_copy(leaf)
    assert lib.apfs_nx_spaceman_ranges_apply(None, blocks, page, C.byref(sentinel)) == 22
    assert bytes(sentinel) == before
    return dict(cases=cases, null_and_zero_container_preserve_output=True)


def replay(lib, parent, output, name):
    source_path = parent/'apfs-nx-volume-map'/name/'target.json.gz'
    source = Snapshot(source_path)
    nx = source.case['registers'][25]
    header = source.uint(nx+0xc0)
    blocks = source.uint(header+0x28)
    sm = source.uint(nx+0xe0)
    sm_page = source.uint(sm+0xc0)
    leaf_object = source.uint(nx+0x118)
    leaf_page = source.uint(leaf_object+0x38)
    raw_sm, original = source.read(sm_page, 4096), source.read(leaf_page, 4096)
    actual = invoke(lib, raw_sm, blocks, original)
    tests = controls(lib, raw_sm, blocks, original, actual)
    target_paths = [parent/'apfs-nx-spaceman'/name/(label+'-target.json.gz')
                    for label in ('bitmap', 'pool')]
    missing = [str(p) for p in target_paths if not p.exists()]
    compared = 0
    if not missing:
        for label, result, path in zip(('bitmap', 'pool'),
                (actual.after_bitmap, actual.after_pool), target_paths):
            expected = Snapshot(path).read(leaf_page, 4096)
            compare(bytes(result), expected, name+' '+label)
            compared += 4096
    root = output/name
    root.mkdir(parents=True, exist_ok=True)
    (root/'bitmap.bin').write_bytes(actual.after_bitmap)
    (root/'pool.bin').write_bytes(actual.after_pool)
    return dict(source=str(source_path), nx=hex(nx), spaceman=hex(sm),
        spaceman_page=hex(sm_page), leaf_page=hex(leaf_page), container_blocks=blocks,
        decoded=fields(actual), before_entries=entries(original),
        after_bitmap_entries=entries(bytes(actual.after_bitmap)),
        after_pool_entries=entries(bytes(actual.after_pool)),
        compared_bytes=compared, missing_targets=missing, controls=tests)


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve()/'apfs_nx_spaceman_ranges.so'
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
        '-shared', '-fPIC', str(HERE/'apfs_nx_range_leaf.c'),
        str(HERE/'apfs_nx_spaceman_ranges.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    lib.apfs_nx_spaceman_ranges_apply.argtypes = [C.POINTER(C.c_ubyte), C.c_uint64,
        C.POINTER(C.c_ubyte), C.POINTER(Output)]
    lib.apfs_nx_spaceman_ranges_apply.restype = C.c_int
    reports = {name: replay(lib, args.parent, args.output, name) for name in ('vm', '8g')}
    missing = [p for r in reports.values() for p in r['missing_targets']]
    status = 'PENDING_APFS_NX_SPACEMAN_RANGES' if missing else 'PASS_APFS_NX_SPACEMAN_RANGES'
    report = dict(status=status, reports=reports,
        compared_bytes=sum(r['compared_bytes'] for r in reports.values()),
        implementation='independent handwritten C caller decode plus existing handwritten range leaf insertion',
        source_logic='A7EC95C..A7EC9C0 -> A77092C; flat helper A7709CC masks LOW31',
        scope='already loaded spaceman page, existing valid single leaf, flat range counts',
        boundary='page-byte model; kernel object lifetime/locks and tree-valued ranges are excluded',
        hardware_input=False, network_input=False, executable_oracle=False)
    (args.output/'compact.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    for name, r in reports.items():
        print(name, 'bitmap', [r['decoded']['bitmap_start'], r['decoded']['bitmap_count']],
            'pool', [r['decoded']['pool_start'], r['decoded']['pool_count']],
            'compared_bytes', r['compared_bytes'], flush=True)
    print(status, flush=True)
    if missing:
        print('missing_targets', *missing, sep='\n', flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE)
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-spaceman-ranges')
    run(p.parse_args())
