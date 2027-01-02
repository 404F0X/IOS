"""Offline C semantics comparison for the first asynchronous APFS write error.

Model inputs come exclusively from descriptor-release frames and explicit
symbol addresses. Saved biodone results are opened only after C returns.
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
STAGES = ('callback', 'remove', 'release', 'detach', 'disk', 'window', 'second')
ENTRIES = (0xa6f8fa8, 0xa6f8ec4, 0x818418c, 0x80271b4,
           0xa15d19c, 0xa6f8948, 0xa6f8c48)


class Input(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in ('buffer', 'heap', 'zone_array',
        'zone_metadata_pointer', 'empty_queue', 'invalid_hash', 'busy_count',
        'thread', 'clock_counter', 'clock_divisors', 'cold_timing_policy')]


class Output(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in ('callback', 'device', 'vnode', 'data',
        'block', 'next_block', 'next_source', 'unit', 'zone', 'free_before',
        'free_after', 'error', 'residual', 'transferred', 'submission_return', 'phases')]


READ = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)
WRITE = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)
EVENT = C.CFUNCTYPE(None, C.c_void_p, C.c_uint, C.POINTER(C.c_uint64))


def load(path):
    with gzip.open(path, 'rt', encoding='utf-8') as f:
        return json.load(f)


class Snapshot:
    def __init__(self, path):
        self.path, self.case = path, load(path)
        self.memory = {block['address']+i: b for block in self.case['blocks']
                       for i, b in enumerate(bytes.fromhex(block['data']))}

    def read(self, address, size):
        return bytes(self.memory[address+i] for i in range(size))

    def uint(self, address, size=8):
        return int.from_bytes(self.read(address, size), 'little')


def uint(memory, address, size=8):
    return int.from_bytes(bytes(memory[address+i] for i in range(size)), 'little')


def replay(lib, parent, expected_root, sample, actor):
    source = Snapshot(parent/sample/f'{actor}.json.gz')
    return replay_snapshot(lib, source, expected_root, sample, actor)


def replay_snapshot(lib, source, expected_root, sample, actor):
    c, original = source.case, source.memory
    assert c['entry'] == B+0x81837a4
    config = Input()
    config.buffer, config.thread = c['registers'][0], c['architecture']['tpidr_el1']
    config.heap, config.zone_array = B+0x7a66ef0, B+0xab60f40
    config.zone_metadata_pointer = B+0x79d3b18
    config.empty_queue, config.invalid_hash = B+0xabec360, B+0xab826e8
    config.busy_count, config.clock_divisors = B+0xabec390, B+0xab28000
    config.clock_counter = c['architecture']['cntvctss_el0']
    # Same cold timing policy declaration as the saved producer; this is
    # the sole absent input byte and has no completion result in it.
    config.cold_timing_policy = 0
    assert B+0xabed498 not in original
    buf = config.buffer
    device, vp, data = (source.uint(buf+o) for o in (0xd0, 0x88, 0x68))
    unit = source.uint(buf+0x5c, 4)
    table = source.uint(config.zone_metadata_pointer)
    zone = source.uint(table+((data >> 14) & 0xffffffff)*16, 2) & 0x3ff
    cache = source.uint(config.zone_array+192*zone+0x40)
    magazine = source.uint(cache+16)
    stats = source.uint(config.heap)
    before_free = source.uint(cache+6, 2)
    first_source, second_source = source.uint(device+0x68), source.uint(device+0x90)
    first_block, second_block = source.uint(device+0x70), source.uint(device+0x98)
    state, writes, reads, phases, errors = dict(original), [], [], [], []

    @READ
    def read(_context, address, dest, size):
        try:
            raw = bytes(state[address+i] for i in range(size))
            C.memmove(dest, raw, size)
            reads.append((address, size, raw.hex()))
            return 1
        except Exception as e:
            errors.append(('read', hex(address), size, repr(e)))
            return 0

    @WRITE
    def write(_context, address, src, size):
        try:
            assert all(address+i in state for i in range(size))
            raw = C.string_at(src, size)
            state.update((address+i, b) for i, b in enumerate(raw))
            writes.append((address, size, raw))
            return 1
        except Exception as e:
            errors.append(('write', hex(address), size, repr(e)))
            return 0

    @EVENT
    def event(_context, phase, args):
        phases.append((phase, list(args[:8]), len(writes)))

    out = Output()
    result = lib.apfs_nx_biodone_reference(C.byref(config), read, write, event, None, C.byref(out))
    assert result == 0 and not errors, (result, errors)
    assert out.phases == len(phases) == len(STAGES)
    # No expected snapshot contributes to the configuration or callbacks.
    actual, cursor, reports, total = dict(original), 0, {}, 0
    stack_lo, stack_hi = c['sp']-0x4000, c['sp']+0x4000
    persistent = [a for a in original if not stack_lo <= a < stack_hi]
    important_spans = {'whole_buf': (buf, 0x150), 'whole_device': (device, 0x500),
        'whole_vnode_prefix': (vp, 0xe0), 'whole_storage_page': (data, unit),
        'whole_heap_stats': (stats, 0x30), 'empty_queue': (config.empty_queue, 16),
        'invalid_hash': (config.invalid_hash, 8), 'busy_count': (config.busy_count, 4),
        'cache_free_count': (cache+6, 2)}
    for phase, arguments, write_count in phases:
        label = STAGES[phase-1]
        for address, _size, raw in writes[cursor:write_count]:
            actual.update((address+i, b) for i, b in enumerate(raw))
        cursor = write_count
        expected = Snapshot(expected_root/sample/f'{label}-{actor}.json.gz')
        assert expected.case['entry'] == B+ENTRIES[phase-1]
        different = [a for a in persistent if actual[a] != expected.memory[a]]
        assert not different, (sample, actor, label, 'persistent differences',
                               [hex(a) for a in different[:16]])
        for name, (address, size) in important_spans.items():
            raw = bytes(actual[address+i] for i in range(size))
            assert raw == expected.read(address, size), (label, name)
        if label == 'callback':
            assert arguments[:2] == expected.case['registers'][:2] == [buf, device]
            assert out.callback == source.uint(buf+0x80) == expected.case['entry']
        elif label in ('remove', 'detach', 'second'):
            nargs = {'remove': 2, 'detach': 3, 'second': 7}[label]
            assert arguments[:nargs] == expected.case['registers'][:nargs]
        elif label == 'release':
            assert arguments[0] == expected.case['registers'][0] == buf
        elif label == 'window':
            assert arguments[0] == expected.case['registers'][0] == out.submission_return
        else:
            assert expected.case['sp'] == c['sp']
        n = len(persistent)
        total += n
        reports[label] = dict(expected=str(expected.path), compared_bytes=n,
            whole_buf_bytes=0x150, whole_device_bytes=0x500,
            arguments=[hex(v) for v in arguments[:7 if label == 'second' else 3 if label == 'detach' else 2]],
            buf_flags=hex(uint(actual, buf+0x4c, 4)),
            errno=uint(actual, buf+0x54, 4), residual=uint(actual, buf+0x60, 4),
            vnode_numoutput=uint(actual, vp+0xac, 4),
            pending_count=uint(actual, device+0x2c, 4),
            free_count=uint(actual, cache+6, 2), different_bytes=0)
    assert out.device == device and out.vnode == vp and out.data == data
    assert out.block == first_block and out.next_block == second_block
    assert out.next_source == second_source
    assert out.error == source.uint(buf+0x54, 4)
    assert out.residual == source.uint(buf+0x60, 4) and out.transferred == 0
    assert out.free_before == before_free and out.free_after == before_free+1
    assert uint(actual, magazine+8*before_free) == data
    assert uint(actual, stats+8) == source.uint(stats+8)+unit
    assert bytes(actual[data+i] for i in range(unit)) == bytes(unit)
    # First/second APFS source pages are separate from the returned buf slot.
    for address in (first_source, second_source):
        assert bytes(actual[address+i] for i in range(unit)) == source.read(address, unit)
    assert uint(actual, buf+0x80) == uint(actual, buf+0xd0) == 0
    assert uint(actual, buf+0x54, 4) == out.error
    assert uint(actual, buf+0x60, 4) == out.residual
    assert uint(actual, config.empty_queue) == buf
    return dict(input=str(source.path), stages=reports,
        buffer=hex(buf), vnode=hex(vp), device=hex(device), callback=hex(out.callback),
        error=out.error, residual=out.residual, transferred=out.transferred,
        submission_return=out.submission_return, sector_size=source.uint(device+0x4f0, 4),
        block_size=unit, logical_sector=source.uint(buf+0x78), removed_block=out.block,
        source_window_blocks=[first_block, second_block],
        source_window_pages=[hex(first_source), hex(second_source)],
        next_source=hex(out.next_source), freed_slot=hex(data), zone=out.zone,
        free_counts=[out.free_before, out.free_after], cleared_bytes=unit,
        queue='BQ_EMPTY', pending_counts=[1, 0, 1], vnode_output_counts=[1, 0],
        compared_persistent_bytes=total, different_bytes=0,
        read_order=[[hex(a), n, raw] for a, n, raw in reads],
        write_order=[[hex(a), n, raw.hex() if n <= 16 else 'zero-filled storage']
                     for a, n, raw in writes],
        saved_clock_counter=config.clock_counter,
        clock_and_window_lock_semantics=True, original_window_pages_unchanged=True)


def bind(lib):
    lib.apfs_nx_biodone_reference.argtypes = [C.POINTER(Input), READ, WRITE, EVENT,
        C.c_void_p, C.POINTER(Output)]
    lib.apfs_nx_biodone_reference.restype = C.c_int


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve()/'apfs_nx_biodone_reference.so'
    subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
        '-shared', '-fPIC', str(HERE/'apfs_nx_biodone_reference.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    bind(lib)
    reports = {}
    for sample in ('vm', '8g'):
        reports[sample] = {}
        for actor in ('target', 'C'):
            r = replay(lib, args.parent, args.expected, sample, actor)
            reports[sample][actor] = r
            print(sample, actor, 'errno', r['error'], 'residual', r['residual'],
                'free', r['free_counts'], 'next_block', r['source_window_blocks'][1],
                'different_bytes', r['different_bytes'], flush=True)
    report = dict(status='PASS_APFS_NX_BIODONE_REFERENCE', reports=reports,
        coverage=['four saved vm/8g x target/C completed metadata writes',
            'v_numoutput decrement, one-shot callback and argument consumption',
            'B_DONE/B_INVAL and release flag transitions, preserved errno/residual',
            'sector-to-block conversion and sole pending-array removal',
            'storage detach before zeroing, zone magazine return and free accounting',
            'whole buf header, device context, vnode prefix, page and heap statistics',
            'unhash/unlink, BQ_EMPTY, busy count and preserved APFS source pages',
            'asynchronous submission return, first-window retirement, second-window source',
            'clock-derived timestamp and uncontended window RW lock transitions',
            'all supplied memory outside the private execution stack at seven milestones'],
        scope='ordinary one-buffer zero-byte error completion, empty destination lists, no waiters',
        excluded=['contention/wakeup paths, multiple pending requests, shadow buffers',
                  'general allocator, device completion, second-window I/O'],
        external_input='cold timing policy byte 0, matching existing software producer',
        handwritten_c=True, kc_executed=False, new_samples=0, hardware_input=False)
    (args.output/'compact.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(report['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-descriptor-release')
    p.add_argument('--expected', type=Path, default=LIVE/'apfs-nx-biodone')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-biodone-reference')
    run(p.parse_args())
