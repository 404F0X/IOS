"""Compare handwritten C cache state with saved, pre-request software runs.

Only stdlib + a C compiler are needed. No instruction interpreter, kernel
image, hardware access, or parent check is imported or rerun. The C library
accepts physical memory size, virtual allocation addresses, and external
clock seconds; expected cache/manager fields never enter the C model.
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
MAX_MEM = B + 0xaba2ac0
MANAGER_SLOT = B + 0xae14dc0
CACHE_SIZE, MANAGER_SIZE = 0x510, 0x1b0
MAX_BUCKETS, AUX_ENTRIES = 4096, 256
MAX_MEMORY = 1 << 40
CANARY = 0xa5a5a5a5a5a5a5a5


class Config(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in (
        'max_mem', 'cache_address', 'buckets_address', 'auxiliary_address',
        'manager_time_seconds', 'cache_time_seconds')]
    _fields_ += [('block_size', C.c_uint32)]


class Requirements(C.Structure):
    _fields_ = [(n, C.c_uint32) for n in (
        'initial_objects', 'objects', 'buckets', 'auxiliary_entries')]
    _fields_ += [('byte_capacity', C.c_uint64), ('manager_budget', C.c_uint64)]


class Snapshot:
    def __init__(self, path):
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            self.case = json.load(f)
        self.spans = [(p['address'], bytes.fromhex(p['data']))
                      for p in self.case['blocks']]

    def read(self, address, size):
        result, present = bytearray(size), bytearray(size)
        for start, data in self.spans:
            lo, hi = max(address, start), min(address + size, start + len(data))
            if hi > lo:
                result[lo-address:hi-address] = data[lo-start:hi-start]
                present[lo-address:hi-address] = b'\1' * (hi-lo)
        assert all(present), ('missing saved memory', hex(address), size)
        return bytes(result)

    def u64(self, address):
        return int.from_bytes(self.read(address, 8), 'little')


def u32(data, offset):
    return int.from_bytes(data[offset:offset+4], 'little')


def u64(data, offset):
    return int.from_bytes(data[offset:offset+8], 'little')


def buffers():
    # Include a trailing guard, and allocate the full public bucket bound.
    cache = (C.c_uint64 * (CACHE_SIZE // 8 + 1))()
    manager = (C.c_uint64 * (MANAGER_SIZE // 8 + 1))()
    buckets = (C.c_uint64 * (MAX_BUCKETS + 1))()
    auxiliary = (C.c_uint64 * (AUX_ENTRIES + 1))()
    for out in (cache, manager, buckets, auxiliary):
        C.memset(C.addressof(out), 0xa5, C.sizeof(out))
    return cache, manager, buckets, auxiliary


def initialize(lib, config):
    out = buffers()
    cache, manager, buckets, auxiliary = out
    assert lib.apfs_nx_cache_state_init(C.byref(config), cache, manager,
        buckets, MAX_BUCKETS, auxiliary, AUX_ENTRIES) == 0
    count = u32(bytes(cache), 0x2b0)
    assert cache[-1] == manager[-1] == auxiliary[-1] == CANARY
    assert all(v == CANARY for v in buckets[count:])
    # The excluded lock spans are explicitly zero placeholders.
    assert bytes(cache)[:0x188] == bytes(0x188)
    assert bytes(manager)[:0x28] == bytes(0x28)
    return out


def compare(actual, expected, label, start=0):
    assert len(actual) == len(expected), label
    if actual != expected:
        first = next(i for i, (a, b) in enumerate(zip(actual, expected)) if a != b)
        raise AssertionError((label, hex(start + first),
                              actual[first:first+16].hex(),
                              expected[first:first+16].hex()))


def replay(lib, parent, output, name):
    path = parent / name / 'request-target.json.gz'
    saved = Snapshot(path)
    cache_address = saved.case['registers'][0]
    manager_address = saved.u64(MANAGER_SLOT)
    expected_cache = saved.read(cache_address, CACHE_SIZE)
    expected_manager = saved.read(manager_address, MANAGER_SIZE)
    memory = saved.u64(MAX_MEM)
    # The established software fixtures use a 24 MHz counter in second 1.
    # This converts only a caller clock input, outside the C runtime model.
    seconds = saved.case['architecture']['cntvctss_el0'] // 24_000_000
    config = Config(memory, cache_address,
        u64(expected_cache, 0x2b8), u64(expected_cache, 0x360),
        seconds, seconds, 4096)
    req = Requirements()
    assert lib.apfs_nx_cache_state_measure(memory, 4096, C.byref(req)) == 0
    assert req.objects == u32(expected_cache, 0x2a0)
    assert req.buckets == u32(expected_cache, 0x2b0)
    assert req.auxiliary_entries == AUX_ENTRIES
    assert req.byte_capacity == u64(expected_cache, 0x3a8)
    assert req.manager_budget == u64(expected_manager, 0x30)
    cache, manager, buckets, auxiliary = initialize(lib, config)
    compare(bytes(cache)[0x188:CACHE_SIZE], expected_cache[0x188:], 'cache', 0x188)
    compare(bytes(manager)[0x28:MANAGER_SIZE], expected_manager[0x28:], 'manager', 0x28)
    bucket_bytes = req.buckets * 8
    compare(bytes(buckets)[:bucket_bytes],
            saved.read(config.buckets_address, bucket_bytes), 'buckets')
    compare(bytes(auxiliary)[:AUX_ENTRIES*8],
            saved.read(config.auxiliary_address, AUX_ENTRIES*8), 'auxiliary')

    # Relocate every virtual pointer and vary both clocks. The library never
    # receives the saved object, expected bytes, or original virtual bases.
    relocated = Config(memory, 0x100000, 0x200000, 0x300000, 17, 29, 4096)
    relocated_out = initialize(lib, relocated)
    changed_cache = bytearray(bytes(cache)[:CACHE_SIZE])
    def put(data, offset, value):
        data[offset:offset+8] = value.to_bytes(8, 'little')
    put(changed_cache, 0x2b8, relocated.buckets_address)
    put(changed_cache, 0x360, relocated.auxiliary_address)
    for i in range(8):
        put(changed_cache, 0x2e0 + i*16, relocated.cache_address + 0x2d8 + i*16)
    put(changed_cache, 0x4f0, relocated.cache_time_seconds)
    compare(bytes(relocated_out[0])[:CACHE_SIZE], changed_cache, 'relocated cache')
    changed_manager = bytearray(bytes(manager)[:MANAGER_SIZE])
    put(changed_manager, 0x1a0, relocated.manager_time_seconds)
    compare(bytes(relocated_out[1])[:MANAGER_SIZE], changed_manager, 'relocated manager')
    compare(bytes(relocated_out[2]), bytes(buckets), 'relocated buckets')
    compare(bytes(relocated_out[3]), bytes(auxiliary), 'relocated auxiliary')

    root = output / name
    root.mkdir(parents=True, exist_ok=True)
    for filename, raw in (
        ('cache.bin', bytes(cache)[:CACHE_SIZE]),
        ('manager.bin', bytes(manager)[:MANAGER_SIZE]),
        ('buckets.bin', bytes(buckets)[:bucket_bytes]),
        ('auxiliary.bin', bytes(auxiliary)[:AUX_ENTRIES*8])):
        (root / filename).write_bytes(raw)
    return dict(source=str(path), memory_bytes=memory,
        initial_objects=req.initial_objects, objects=req.objects,
        buckets=req.buckets, bucket_mask=req.buckets-1,
        byte_capacity=req.byte_capacity, manager_budget=req.manager_budget,
        cache_address=hex(cache_address), buckets_address=hex(config.buckets_address),
        auxiliary_address=hex(config.auxiliary_address), empty_queues=8,
        auxiliary_entries=AUX_ENTRIES, time_seconds=seconds,
        compared_bytes=(CACHE_SIZE-0x188)+(MANAGER_SIZE-0x28)+bucket_bytes+2048,
        relocated_clock_and_pointer_check=True)


def boundaries(lib):
    measure_rows = []
    # The small-memory transition and upper supported bound exercise the
    # existing policy through the new public API, without replaying old tests.
    for memory, initial, objects, buckets in (
        (1, 2500, 2500, 1024),
        ((3 << 28)-1, 2500, 2500, 1024),
        (3 << 28, 4096, 4096, 1024),
        (8 << 30, 36864, 10064, 4096),
        (MAX_MEMORY, None, 10064, 4096)):
        r = Requirements()
        assert lib.apfs_nx_cache_state_measure(memory, 4096, C.byref(r)) == 0
        assert (r.objects, r.buckets) == (objects, buckets)
        if initial is not None:
            assert r.initial_objects == initial
        measure_rows.append(dict(memory_bytes=memory, objects=r.objects, buckets=r.buckets))

    base = Config(512 << 20, 0x100000, 0x200000, 0x300000, 1, 1, 4096)
    # Every rejected call must preserve all supplied storage, including tails.
    rejected = []
    for name, changes, bucket_capacity, auxiliary_capacity, status in (
        ('zero memory', {'max_mem': 0}, MAX_BUCKETS, AUX_ENTRIES, 1),
        ('unsupported block', {'block_size': 8192}, MAX_BUCKETS, AUX_ENTRIES, 1),
        ('memory bound', {'max_mem': MAX_MEMORY+1}, MAX_BUCKETS, AUX_ENTRIES, 2),
        ('short buckets', {}, 1023, AUX_ENTRIES, 3),
        ('short auxiliary', {}, MAX_BUCKETS, AUX_ENTRIES-1, 3),
        ('zero base', {'cache_address': 0}, MAX_BUCKETS, AUX_ENTRIES, 2),
        ('unaligned base', {'buckets_address': 0x200001}, MAX_BUCKETS, AUX_ENTRIES, 2),
        ('wrapping base', {'auxiliary_address': (1 << 64)-8}, MAX_BUCKETS, AUX_ENTRIES, 2),
        ('cache bucket overlap', {'buckets_address': 0x100008}, MAX_BUCKETS, AUX_ENTRIES, 2),
        ('cache auxiliary overlap', {'auxiliary_address': 0x100008}, MAX_BUCKETS, AUX_ENTRIES, 2),
        ('array overlap', {'auxiliary_address': 0x200008}, MAX_BUCKETS, AUX_ENTRIES, 2)):
        config = Config.from_buffer_copy(base)
        for field, value in changes.items():
            setattr(config, field, value)
        out = buffers()
        before = tuple(bytes(b) for b in out)
        cache, manager, buckets, auxiliary = out
        actual = lib.apfs_nx_cache_state_init(C.byref(config), cache, manager,
            buckets, bucket_capacity, auxiliary, auxiliary_capacity)
        assert actual == status, (name, actual, status)
        assert tuple(bytes(b) for b in out) == before, name
        rejected.append(name)
    req = Requirements()
    C.memset(C.addressof(req), 0xa5, C.sizeof(req))
    before = bytes(req)
    for memory, block, status in ((0, 4096, 1), (1, 0, 1), (MAX_MEMORY+1, 4096, 2)):
        assert lib.apfs_nx_cache_state_measure(memory, block, C.byref(req)) == status
        assert bytes(req) == before
    assert lib.apfs_nx_cache_state_measure(1, 4096, None) == 1
    out = buffers()
    before = tuple(bytes(b) for b in out)
    assert lib.apfs_nx_cache_state_init(None, out[0], out[1], out[2],
        MAX_BUCKETS, out[3], AUX_ENTRIES) == 1
    assert tuple(bytes(b) for b in out) == before
    return dict(measure=measure_rows, rejected_without_mutation=rejected,
                measure_error_preservation=True, null_input_rejected=True)


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve() / 'apfs_nx_cache_state.so'
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
        '-fPIC', '-shared', str(HERE/'apfs_nx_cache.c'),
        str(HERE/'apfs_nx_cache_state.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    lib.apfs_nx_cache_state_measure.argtypes = [C.c_uint64, C.c_uint32, C.POINTER(Requirements)]
    lib.apfs_nx_cache_state_measure.restype = C.c_int
    lib.apfs_nx_cache_state_init.argtypes = [C.POINTER(Config), C.c_void_p, C.c_void_p,
        C.POINTER(C.c_uint64), C.c_size_t, C.POINTER(C.c_uint64), C.c_size_t]
    lib.apfs_nx_cache_state_init.restype = C.c_int
    reports = {}
    for name in ('vm', '8g'):
        reports[name] = replay(lib, args.parent, args.output, name)
        r = reports[name]
        print(name, 'objects', r['objects'], 'buckets', r['buckets'],
              'matched_bytes', r['compared_bytes'], flush=True)
    limits = boundaries(lib)
    status = 'PASS_APFS_NX_CACHE_STATE'
    report = dict(status=status, reports=reports, boundaries=limits,
        implementation='handwritten C with existing cache sizing policy',
        runtime_dependencies='C11 library only; caller-owned buffers',
        compared_cache_range='[0x188,0x510)',
        compared_manager_range='[0x28,0x1b0)',
        excluded=['opaque kernel locks and lock-group/tag bookkeeping',
                  'allocator, global publication and global byte accounting',
                  'boot/sysctl parsing and raw clock conversion',
                  'reuse/error paths, subsequent object creation and I/O'],
        scope='fresh ordinary cache; 4096-byte blocks; empty command line; mount_flags bit 0 clear',
        max_memory_bytes=MAX_MEMORY, hardware_input=False)
    (args.output/'compact.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(status, flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-cache-handoff')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-cache-state')
    run(p.parse_args())
