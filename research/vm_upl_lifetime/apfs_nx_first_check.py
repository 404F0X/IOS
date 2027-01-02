"""Compare independent C NX publication/registration/media operations to saved runs.

Uses only stdlib and gcc. Saved apfs-nx-object is the allocator/retain input;
apfs-nx-publish, -gc and -media are expected outputs, never executable oracles.
No interpreter, kernel image, parent check, hardware or live mount is run.
"""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
LIVE = Path('../../sptm-boot-region-transition-live')
NX_SIZE, CACHE_SIZE, BLOCK_SIZE = 0x4a8, 0x510, 4096
B = 0xfffffe0000000000
GC_TABLE = B + 0xab825d0
KEYBAG_CALLBACK = B + 0xa703d34
GC_CALLBACK = B + 0xa7f16b4
# Descriptor-created opaque lock storage: no lock emulation is claimed.
LOCK_SPANS = [(0x150, 0x190), (0x1b0, 0x1c0), (0x1c8, 0x1d8),
              (0x1f8, 0x208), (0x260, 0x290), (0x328, 0x368),
              (0x3e8, 0x408), (0x490, 0x4a8)]
GUARD = b'\xa5' * 8


class Config(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in (
        'cache_address', 'object_address', 'data_address', 'device_address',
        'keybag_address', 'keybag_callback_address', 'block_count')]
    _fields_ += [('sector_size', C.c_uint32)]


class GCEntry(C.Structure):
    _fields_ = [('callback_address', C.c_uint64), ('object_address', C.c_uint64)]


class Snapshot:
    def __init__(self, path):
        self.path = path
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            self.case = json.load(f)
        self.spans = [(p['address'], bytes.fromhex(p['data']))
                      for p in self.case['blocks']]

    def read(self, address, size):
        result, present = bytearray(size), bytearray(size)
        for start, data in self.spans:
            lo, hi = max(address, start), min(address+size, start+len(data))
            if hi > lo:
                result[lo-address:hi-address] = data[lo-start:hi-start]
                present[lo-address:hi-address] = b'\1' * (hi-lo)
        assert all(present), ('missing saved memory', str(self.path), hex(address), size)
        return bytes(result)

    def u64(self, address):
        return int.from_bytes(self.read(address, 8), 'little')


def u64(data, offset):
    return int.from_bytes(data[offset:offset+8], 'little')


def u32(data, offset):
    return int.from_bytes(data[offset:offset+4], 'little')


def put64(data, offset, value):
    data[offset:offset+8] = value.to_bytes(8, 'little')


def buffer(raw):
    return (C.c_ubyte * (len(raw)+8)).from_buffer_copy(raw+GUARD)


def compare(actual, expected, label, offset=0):
    assert len(actual) == len(expected), label
    if actual != expected:
        i = next(i for i, (a, b) in enumerate(zip(actual, expected)) if a != b)
        raise AssertionError((label, hex(offset+i), actual[i:i+16].hex(),
                              expected[i:i+16].hex()))
    return len(actual)


def compare_object(actual, expected, label):
    count, start = 0, 0
    for lo, hi in LOCK_SPANS + [(NX_SIZE, NX_SIZE)]:
        count += compare(actual[start:lo], expected[start:lo], label, start)
        start = hi
    return count


def guards(*buffers):
    assert all(bytes(b)[-8:] == GUARD for b in buffers)


def initialize(lib, config, raw_object, raw_cache, raw_block, raw_buckets):
    obj, cache, block = map(buffer, (raw_object, raw_cache, raw_block))
    buckets = (C.c_uint64 * (len(raw_buckets)//8+1)).from_buffer_copy(raw_buckets+GUARD)
    keybag = buffer(b'\xa5'*0x48)
    assert lib.apfs_nx_first_initialize(C.byref(config), obj, block, keybag) == 0
    guards(obj, cache, block, buckets, keybag)
    # Lock initialization is explicitly outside the C operation.
    for lo, hi in LOCK_SPANS:
        assert bytes(obj)[lo:hi] == raw_object[lo:hi]
    assert bytes(keybag)[:16] == bytes(16)
    return obj, cache, block, buckets, keybag


def publish(lib, config, out):
    obj, cache, block, buckets, keybag = out
    published = C.c_uint64()
    assert lib.apfs_nx_first_publish(C.byref(config), obj, cache, buckets,
        len(buckets)-1, C.byref(published)) == 0
    assert published.value == config.object_address
    guards(*out)
    return published


def replay(lib, parent, image, output, name):
    def saved(stage, filename='target'):
        return Snapshot(parent/stage/name/(filename+'.json.gz'))
    source = saved('apfs-nx-object')
    descriptor = saved('apfs-nx-publish', 'initialized-target')
    published = saved('apfs-nx-publish')
    gc = saved('apfs-nx-gc', 'first-target')
    full = saved('apfs-nx-gc', 'full-target')
    media = saved('apfs-nx-media')
    x = source.case['registers']
    obj_address, cache_address = x[25], x[19]
    raw_object = source.read(obj_address, NX_SIZE)
    raw_cache = source.read(cache_address, CACHE_SIZE)
    data_address = u64(raw_object, 0x38)
    raw_block = source.read(data_address, BLOCK_SIZE)
    buckets_address = u64(raw_cache, 0x2b8)
    count = u32(raw_cache, 0x2b0)
    raw_buckets = source.read(buckets_address, count*8)
    arg = source.u64(source.case['sp']+0x68)
    # Caller-owned allocation addresses and linkable callback symbols are
    # inputs. No initialized descriptor/header bytes are passed to C.
    config = Config(cache_address, obj_address, data_address,
        source.u64(arg+0x18), descriptor.u64(obj_address+0x1c0),
        KEYBAG_CALLBACK, source.u64(arg+8), 512)
    out = initialize(lib, config, raw_object, raw_cache, raw_block, raw_buckets)
    obj, cache, block, buckets, keybag = out
    matched = compare_object(bytes(obj)[:NX_SIZE], descriptor.read(obj_address, NX_SIZE), 'descriptor')
    matched += compare(bytes(block)[:BLOCK_SIZE], descriptor.read(data_address, BLOCK_SIZE), 'temporary NXSB')
    matched += compare(bytes(keybag)[16:0x48], descriptor.read(config.keybag_address+16, 0x38), 'keybag', 16)
    publish(lib, config, out)
    matched += compare_object(bytes(obj)[:NX_SIZE], published.read(obj_address, NX_SIZE), 'published object')
    matched += compare(bytes(cache)[0x180:CACHE_SIZE], published.read(cache_address+0x180, CACHE_SIZE-0x180), 'published cache', 0x180)
    matched += compare(bytes(buckets)[:-8], published.read(buckets_address, count*8), 'published buckets')

    table = (GCEntry * 16)()
    assert lib.apfs_nx_first_gc_register(table, GC_CALLBACK, obj_address) == 0
    matched += compare(bytes(table), gc.read(GC_TABLE, 256), 'GC first free')
    for entry in table:
        entry.callback_address = GC_CALLBACK
        entry.object_address = obj_address
    before = bytes(table)
    assert lib.apfs_nx_first_gc_register(table, GC_CALLBACK, obj_address) == 12
    assert bytes(table) == before
    matched += compare(bytes(table), full.read(GC_TABLE, 256), 'GC full')

    image_block = image.read_bytes()
    assert len(image_block) == BLOCK_SIZE
    disk = buffer(image_block)
    assert lib.apfs_nx_first_select_media(C.byref(config), obj, cache, block,
        disk, BLOCK_SIZE) == 0
    matched += compare(bytes(block)[:BLOCK_SIZE], media.read(data_address, BLOCK_SIZE), 'media NXSB')
    matched += compare(bytes(cache)[0x180:CACHE_SIZE], media.read(cache_address+0x180, CACHE_SIZE-0x180), 'media cache', 0x180)
    compare_object(bytes(obj)[:NX_SIZE], media.read(obj_address, NX_SIZE), 'media object')
    assert bytes(disk)[:BLOCK_SIZE] == image_block
    guards(*out, disk)

    # Relocate all publication pointers, vary the device geometry and header
    # identity fields, and prove next_oid is copied from media instead of
    # reproducing a fixed oracle value. This is a separate caller input.
    rc = Config(0x100000, 0x200000, 0x300000, 0x400000,
                0x500000, 0x600004, 0x12345678, 512)
    ro, rcache, rb = map(bytearray, (raw_object, raw_cache, raw_block))
    put64(ro, 0, rc.cache_address)
    put64(ro, 0x18, 0x700000)
    put64(ro, 0x38, rc.data_address)
    put64(rb, 8, 0x2b)
    put64(rb, 16, 0x2c)
    put64(rcache, 0x2b8, 0x800000)
    for i in range(8):
        put64(rcache, 0x2e0+i*16, rc.cache_address+0x2d8+i*16)
    rout = initialize(lib, rc, bytes(ro), bytes(rcache), bytes(rb), raw_buckets)
    r_obj, r_cache, r_block, r_buckets, r_keybag = rout
    assert bytes(r_block)[:0x20] == rb[:0x20]
    assert u64(bytes(r_block), 0x28) == rc.block_count
    assert u64(bytes(r_obj), 0xc8) == rc.device_address
    assert u64(bytes(r_obj), 0x1e0) == rc.object_address+0x1d8
    assert u64(bytes(r_obj), 0x210) == rc.object_address+0x208
    assert u64(bytes(r_keybag), 0x20) == rc.keybag_callback_address
    assert u64(bytes(r_keybag), 0x28) == rc.object_address
    publish(lib, rc, rout)
    assert r_buckets[1] == rc.object_address
    assert u64(bytes(r_obj), 0x50) == 0x800008
    assert u64(bytes(r_obj), 0x60) == rc.cache_address+0x2d8
    assert u64(bytes(r_cache), 0x2d8) == rc.object_address
    assert u64(bytes(r_cache), 0x2e0) == rc.object_address+0x58
    varied_media = bytearray(image_block)
    put64(varied_media, 0x58, 0x123456789)
    put64(varied_media, 0x10, 0x3f)
    varied_media[0xfff] ^= 0x5a
    varied_disk = buffer(bytes(varied_media))
    assert lib.apfs_nx_first_select_media(C.byref(rc), r_obj, r_cache,
        r_block, varied_disk, BLOCK_SIZE) == 0
    assert bytes(r_block)[:BLOCK_SIZE] == varied_media
    assert u64(bytes(r_cache), 0x180) == rc.object_address
    assert u64(bytes(r_cache), 0x188) == 0x123456789
    guards(*rout, varied_disk)

    root = output/name
    root.mkdir(parents=True, exist_ok=True)
    for filename, raw in [('object.bin', bytes(obj)[:NX_SIZE]),
                          ('cache.bin', bytes(cache)[:CACHE_SIZE]),
                          ('buckets.bin', bytes(buckets)[:-8]),
                          ('nxsb.bin', bytes(block)[:BLOCK_SIZE]),
                          ('gc-full.bin', bytes(table))]:
        (root/filename).write_bytes(raw)
    return dict(object=hex(obj_address), cache=hex(cache_address), buckets=count,
        bucket=1, bytes_compared=matched, media_bytes=BLOCK_SIZE,
        temporary_xid=u64(raw_block, 16), final_xid=u64(bytes(block), 16),
        next_oid=u64(bytes(cache), 0x188), gc_slot=0, gc_full_errno=12,
        relocated_inputs=True, varied_media_next_oid=True,
        sources=[str(s.path) for s in (source, descriptor, published, gc, full, media)])


def boundaries(lib):
    # First-free scanning includes holes and stale contexts, and must leave
    # every other entry unchanged. Exercise all sixteen possible positions.
    for free in range(16):
        table = (GCEntry * 16)(*(GCEntry(0x1000+i*4, 0x2000+i*8) for i in range(16)))
        table[free].callback_address = 0
        before = bytearray(bytes(table))
        assert lib.apfs_nx_first_gc_register(table, 0x3000, 0x4000) == 0
        put64(before, free*16, 0x3000)
        put64(before, free*16+8, 0x4000)
        assert bytes(table) == before
    table = (GCEntry * 16)()
    before = bytes(table)
    for callback, obj in [(0, 1), (1, 0)]:
        assert lib.apfs_nx_first_gc_register(table, callback, obj) == 1
        assert bytes(table) == before
    assert lib.apfs_nx_first_gc_register(None, 1, 1) == 1

    obj = bytearray(NX_SIZE)
    for off, value in [(0, 0x100000), (0x38, 0x300000), (0x70, 1), (0x78, 1), (0x10, 0x80000042)]:
        put64(obj, off, value)
    for off, value in [(0x24, 0x80000001), (0x2c, NX_SIZE), (0x30, BLOCK_SIZE)]:
        obj[off:off+4] = value.to_bytes(4, 'little')
    cache = bytearray(CACHE_SIZE)
    for off, value in [(0x298, 4096), (0x2b0, 4), (0x2b4, 3)]:
        cache[off:off+4] = value.to_bytes(4, 'little')
    put64(cache, 0x2b8, 0x800000)
    put64(cache, 0x2e0, 0x1002d8)
    config = Config(0x100000, 0x200000, 0x300000, 0x400000,
                    0x500000, 0x600000, 12345, 512)
    out = initialize(lib, config, bytes(obj), bytes(cache), bytes(BLOCK_SIZE), bytes(32))
    nx, ca, block, buckets, keybag = out
    dest = C.c_uint64()
    def state():
        return tuple(bytes(b) for b in out)+(bytes(dest),)
    rejected = []
    before = state()
    assert lib.apfs_nx_first_publish(C.byref(config), nx, ca, buckets, 3, C.byref(dest)) == 3
    assert state() == before
    rejected.append('short bucket capacity')
    buckets[1] = 0x1234
    before = state()
    assert lib.apfs_nx_first_publish(C.byref(config), nx, ca, buckets, 4, C.byref(dest)) == 2
    assert state() == before
    rejected.append('occupied bucket')
    buckets[1] = 0
    publish(lib, config, out)
    before = state()
    assert lib.apfs_nx_first_publish(C.byref(config), nx, ca, buckets, 4, C.byref(dest)) == 2
    assert state() == before
    rejected.append('repeated publication')
    disk = buffer(bytes([0x6b])*BLOCK_SIZE)
    for size in (0, BLOCK_SIZE-1, BLOCK_SIZE+1):
        assert lib.apfs_nx_first_select_media(C.byref(config), nx, ca, block, disk, size) == 3
        assert state() == before
    rejected.append('wrong media length')
    assert lib.apfs_nx_first_select_media(C.byref(config), nx, ca, block, block, BLOCK_SIZE) == 0
    guards(*out, disk)
    return dict(first_free_positions=16, stale_context_overwritten=True,
        rejected_without_mutation=rejected, identical_source_destination=True,
        null_gc_input=True)


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve()/'apfs_nx_first.so'
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
        '-shared', '-fPIC', str(HERE/'apfs_nx_first.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    lib.apfs_nx_first_initialize.argtypes = [C.POINTER(Config), C.c_void_p, C.c_void_p, C.c_void_p]
    lib.apfs_nx_first_publish.argtypes = [C.POINTER(Config), C.c_void_p, C.c_void_p,
        C.c_void_p, C.c_size_t, C.POINTER(C.c_uint64)]
    lib.apfs_nx_first_gc_register.argtypes = [C.POINTER(GCEntry), C.c_uint64, C.c_uint64]
    lib.apfs_nx_first_select_media.argtypes = [C.POINTER(Config), C.c_void_p,
        C.c_void_p, C.c_void_p, C.c_void_p, C.c_size_t]
    reports = {}
    for name in ('vm', '8g'):
        r = reports[name] = replay(lib, args.parent, args.image, args.output, name)
        print(name, 'buckets', r['buckets'], 'matched_bytes', r['bytes_compared'],
              'xid', r['final_xid'], 'next_oid', r['next_oid'], flush=True)
    limits = boundaries(lib)
    status = 'PASS_APFS_NX_FIRST'
    report = dict(status=status, reports=reports, boundaries=limits,
        implementation='handwritten C; caller-owned typed nx_t/cache images and buffers',
        runtime_dependencies='C11 library only',
        scope='first retained type-1 nx_t; fresh empty bucket/queue; normal 4096-byte nonvirtual media path',
        object_lock_exclusions=[[hex(lo), hex(hi)] for lo, hi in LOCK_SPANS],
        cache_compared_range='[0x180,0x510)', keybag_compared_range='[0x10,0x48)',
        excluded=['allocator, retain/reference state and their byte accounting are input',
            'kernel lock implementations, lock groups, global descriptor callbacks',
            'GC serialization/owner lock, callback invocation and unregister',
            'device attachment, ioctl dispatch, media validation/selection and policy',
            'name copy, nonempty bucket/queue, subsequent objects and general mount errors'],
        hardware_input=False)
    (args.output/'compact.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(status, flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE)
    p.add_argument('--image', type=Path, default=LIVE/'apfs-volume-image'/'21G101-NXSB.bin')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-first')
    run(p.parse_args())
