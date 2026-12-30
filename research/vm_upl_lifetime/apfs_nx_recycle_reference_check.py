"""Offline comparison of handwritten APFS -> XNU metadata-header reuse.

The saved NEWBUF input provides the old header, list state, counters, vnode
and source page. A fresh 4 KiB slot and callback address are declared inputs,
as in the normal software inventory. Expected output bytes are used only
after C returns. Runtime requires stdlib and gcc, without KC execution.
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
BUFFER, EMPTY, INVALID = B+0x1d300000, B+0xabec360, B+0xab826e8
BUCKETS, MUTEX, BUSY = B+0x1d280000, B+0xabec310, B+0xabec390
INCORE, STATS, MISSES = B+0xab826f8, B+0x1d320000, B+0xab82710
ZONE = B+0xab60f40+655*0xc0
BACKING, CALLBACK = B+0x1dbe0000, B+0xa6f8fa8
Header, Page = C.c_ubyte*0x150, C.c_ubyte*4096


class Input(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in (
        'buffer_address', 'empty_address', 'invalid_address',
        'hash_table_address', 'hash_mask', 'vnode_address', 'logical_block',
        'backing_address', 'callback_address', 'callback_context',
        'empty_first', 'empty_last', 'invalid_first', 'bucket_first',
        'vnode_clean_first', 'mutex_owner', 'allocated_bytes', 'freed_bytes',
        'misses', 'incore_count')]
    _fields_ += [(n, C.c_uint32) for n in (
        'busy_count', 'device_number', 'available_pages', 'vnode_type')]


class Output(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in (
        'buffer_address', 'empty_first', 'empty_last', 'invalid_first',
        'bucket_address', 'bucket_first', 'vnode_clean_first', 'mutex_owner',
        'allocated_bytes', 'freed_bytes', 'misses', 'incore_count')]
    _fields_ += [('busy_count', C.c_uint32), ('available_pages', C.c_uint32),
                ('header', Header), ('data', Page)]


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


def invoke(lib, config, header, page, expected=0):
    old, source = Header.from_buffer_copy(header), Page.from_buffer_copy(page)
    storage = (C.c_ubyte*(C.sizeof(Output)+8))()
    C.memset(storage, 0xa5, C.sizeof(storage))
    before = bytes(config), bytes(old), bytes(source)
    status = lib.apfs_nx_recycle_reference(C.byref(config), old, source,
        C.cast(storage, C.POINTER(Output)))
    assert status == expected, (status, expected)
    assert before == (bytes(config), bytes(old), bytes(source))
    assert bytes(storage)[-8:] == b'\xa5'*8
    if status:
        assert bytes(storage) == b'\xa5'*C.sizeof(storage)
        return None
    return Output.from_buffer_copy(bytes(storage)[:C.sizeof(Output)])


def controls(lib, config, header, page):
    rejected = []
    for name, field, value, code in (
            ('no raw page', 'available_pages', 0, 12),
            ('nonempty destination hash', 'bucket_first', 0x1000, 45),
            ('nonempty clean vnode list', 'vnode_clean_first', 0x1000, 45),
            ('queue contains another head', 'empty_first', 0x1000, 45),
            ('invalid empty tail', 'empty_last', 0x1000, 45),
            ('mutex not owned', 'mutex_owner', 0, 45),
            ('regular vnode outside scope', 'vnode_type', 1, 45),
            ('invalid hash mask', 'hash_mask', 5, 22),
            ('allocation counter overflow', 'allocated_bytes', (1 << 64)-1, 22),
            ('busy counter overflow', 'busy_count', (1 << 32)-1, 22)):
        c = Input.from_buffer_copy(config)
        setattr(c, field, value)
        invoke(lib, c, header, page, code)
        rejected.append(name)
    for name, at, value, size in (
            ('delayed write outside scope', 0x4c, 8, 4),
            ('locked buffer outside scope', 0x4c, 16, 4),
            ('old backing outside scope', 0x68, 0x1000, 8),
            ('credential release outside scope', 0x90, 0x1000, 8),
            ('already busy', 0x50, 1, 4)):
        h = bytearray(header)
        h[at:at+size] = value.to_bytes(size, 'little')
        invoke(lib, config, h, page, 45)
        rejected.append(name)

    c = Input.from_buffer_copy(config)
    c.buffer_address, c.empty_address, c.invalid_address = 0x100000, 0x200000, 0x210000
    c.hash_table_address, c.hash_mask, c.vnode_address = 0x220000, 127, 0x300100
    c.logical_block = 0x12345
    c.backing_address, c.callback_address, c.callback_context = 0x400000, 0x500000, 0x600000
    c.empty_first, c.empty_last, c.invalid_first = c.buffer_address, c.buffer_address+0x20, c.buffer_address
    c.device_number, c.vnode_type, c.available_pages = 0x12345678, 4, 3
    h = bytearray(header)
    h[8:16], h[0x28:0x30] = c.invalid_address.to_bytes(8, 'little'), c.empty_address.to_bytes(8, 'little')
    h[0x38:0x48] = bytes(range(16))  # b_timestamp_tv is not reset.
    h[0x4c:0x50] = (0x04070001).to_bytes(4, 'little')
    h[0xa8:0xc8] = bytes(range(32))  # unrelated device bookkeeping.
    for at, size in ((0x30, 4), (0x54, 4), (0x5c, 8), (0xa0, 8), (0xc8, 8),
                     (0xd8, 16), (0xe8, 4), (0xf8, 32), (0x118, 4)):
        h[at:at+size] = b'\x77'*size
    changed_page = bytes((i*19+7) & 255 for i in range(4096))
    out = invoke(lib, c, h, changed_page)
    assert uint(out.header, 0x4c, 4) == 0x0c800902
    assert uint(out.header, 8) == c.hash_table_address+8*(((c.vnode_address >> 8)+c.logical_block)&127)
    assert uint(out.header, 0x18) == c.vnode_address+0x80
    assert uint(out.header, 0x28) == c.empty_address
    assert uint(out.header, 0x64, 4) == c.device_number
    assert uint(out.header, 0x68) == c.backing_address
    assert uint(out.header, 0x70) == uint(out.header, 0x78) == c.logical_block
    assert uint(out.header, 0x80) == c.callback_address
    assert uint(out.header, 0x88) == c.vnode_address
    assert uint(out.header, 0xd0) == c.callback_context
    assert bytes(out.header)[0x38:0x48] == bytes(range(16))
    assert bytes(out.header)[0xa8:0xc8] == bytes(range(32))
    for at, size in ((0x30, 4), (0x54, 4), (0x60, 4), (0xa0, 8), (0xc8, 8),
                     (0xd8, 16), (0xe8, 4), (0xf8, 32), (0x118, 4)):
        assert not any(bytes(out.header)[at:at+size]), hex(at)
    assert bytes(out.data) == changed_page and out.available_pages == 2
    return dict(rejected_without_mutation=rejected, relocated_addresses_and_hash=True,
        varied_logical_block_callback_context_device_and_page=True,
        hdralloc_preserved=True, reset_and_untouched_header_fields=True,
        character_device_vnode=True)


def replay(lib, parent, name):
    source_path = parent/'apfs-nx-sync'/name/'target.json.gz'
    expected_path = parent/'apfs-nx-recycle'/name/'target.json.gz'
    source = Snapshot(source_path)
    x = source.case['registers']
    assert source.case['entry'] == B+0x8187aa0
    c = Input()
    c.buffer_address, c.empty_address, c.invalid_address = BUFFER, EMPTY, INVALID
    c.hash_table_address, c.hash_mask = x[26], source.uint(B+0xab826d8)
    c.vnode_address, c.logical_block = x[20], x[21]
    c.backing_address, c.callback_address = BACKING, CALLBACK
    # buf_getblk prologue 8186d18 saves caller x19 at FP-8; that caller is
    # APFS's device-write routine, which keeps its device context in x19.
    c.callback_context = source.uint(x[29]-8)
    page_address = source.uint(c.callback_context+0x68)
    assert source.uint(c.callback_context) == c.vnode_address
    page = source.read(page_address, 4096)
    header = source.read(BUFFER, 0x150)
    c.empty_first, c.empty_last = source.uint(EMPTY), source.uint(EMPTY+8)
    c.invalid_first = source.uint(INVALID)
    slot = ((c.vnode_address >> 8)+c.logical_block)&c.hash_mask
    assert slot == x[22]
    c.bucket_first = source.uint(c.hash_table_address+8*slot)
    c.vnode_clean_first = source.uint(c.vnode_address+0x80)
    c.mutex_owner = source.uint(MUTEX+8)
    c.allocated_bytes, c.freed_bytes = source.uint(STATS), source.uint(STATS+8)
    c.busy_count, c.incore_count = source.uint(BUSY, 4), source.uint(INCORE)
    c.vnode_type = source.uint(c.vnode_address+0x70, 2)
    specinfo = source.uint(c.vnode_address+0x78)
    c.device_number = source.uint(specinfo+0x18, 4)
    cache = source.uint(ZONE+0x40)
    assert source.uint(cache+4, 2) == 0
    # Explicit normal allocation inventory added by the saved experiment.
    c.available_pages, c.misses = 1, 0
    out = invoke(lib, c, header, page)

    # Expected snapshots are first consulted after the model has returned.
    expected = Snapshot(expected_path)
    matched = compare(bytes(out.header), expected.read(BUFFER, 0x150), 'whole buffer header')
    matched += compare(bytes(out.data), expected.read(BACKING, 4096), 'whole copied page')
    fields = [
        (EMPTY, out.empty_first, 8), (EMPTY+8, out.empty_last, 8),
        (INVALID, out.invalid_first, 8), (out.bucket_address, out.bucket_first, 8),
        (c.vnode_address+0x80, out.vnode_clean_first, 8),
        (MUTEX+8, out.mutex_owner, 8), (BUSY, out.busy_count, 4),
        (INCORE, out.incore_count, 8), (MISSES, out.misses, 8),
        (cache+4, out.available_pages, 2)]
    for address, value, size in fields:
        matched += compare(value.to_bytes(size, 'little'), expected.read(address, size), hex(address))
    stats = bytearray(source.read(STATS, 0x30))
    stats[:8], stats[8:16] = out.allocated_bytes.to_bytes(8, 'little'), out.freed_bytes.to_bytes(8, 'little')
    matched += compare(bytes(stats), expected.read(STATS, 0x30), 'whole isolated heap stats')
    assert expected.case['entry'] == B+0x8185ccc
    assert expected.case['registers'][0] == out.buffer_address
    return dict(input=str(source_path), expected=str(expected_path),
        stop='buf_bawrite entry', buffer=hex(out.buffer_address),
        logical_block=c.logical_block, source_page=hex(page_address),
        source_oid=uint(page, 8), source_xid=uint(page, 16),
        backing=hex(c.backing_address), callback=hex(c.callback_address),
        callback_context=hex(c.callback_context), bucket_slot=slot,
        flags=hex(uint(out.header, 0x4c, 4)), busy_count=out.busy_count,
        allocated_bytes_delta=out.allocated_bytes-c.allocated_bytes,
        freed_bytes_delta=out.freed_bytes-c.freed_bytes,
        miss_delta=out.misses-c.misses,
        whole_header_bytes=0x150, whole_payload_bytes=4096,
        compared_bytes=matched, different_bytes=0,
        queue_hash_vnode_mutex_accounting_and_magazine_match=True,
        controls=controls(lib, c, header, page))


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve()/'apfs_nx_recycle.so'
    subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
        '-shared', '-fPIC', str(HERE/'apfs_nx_recycle.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    lib.apfs_nx_recycle_reference.argtypes = [C.POINTER(Input), C.POINTER(C.c_ubyte),
        C.POINTER(C.c_ubyte), C.POINTER(Output)]
    lib.apfs_nx_recycle_reference.restype = C.c_int
    reports = {name: replay(lib, args.parent, name) for name in ('vm', '8g')}
    result = dict(status='PASS_APFS_NX_RECYCLE_REFERENCE', reports=reports,
        implementation='independent handwritten C, no instruction execution or expected-byte filling',
        source_logic='getnewbuf -> bcleanbuf(FALSE) -> buf_getblk metadata attach -> allocbuf -> page copy -> callback registration -> buf_bawrite entry',
        scope='unique BQ_EMPTY/invalhash head; empty target hash and vnode clean list; detached 21G101 0x150-byte header; one 4 KiB allocation',
        model='offline ordinary filesystem state transition, not an actual mounted kernel',
        excluded=['nonempty/colliding lists, competing lookups, waits and allocation failure cleanup',
            'old backing or credential release, buffer shadows and detailed allocator internals',
            'buf_bawrite execution, device strategy and completion'],
        hardware_input=False, network_input=False, executable_oracle=False)
    (args.output/'compact.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    for name, report in reports.items():
        print(name, 'header', report['whole_header_bytes'], 'page', report['whole_payload_bytes'],
            'flags', report['flags'], 'matched_bytes', report['compared_bytes'], 'differences', 0, flush=True)
    print(result['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE)
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-recycle-reference')
    run(p.parse_args())
