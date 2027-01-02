"""Compare readable C with the saved ordinary UPL miss/resident executions.

Only the eight existing vm/8g x target/C x empty/resident inputs are used.
This checker runs gcc and the handwritten model, not the KC executor.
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
PHASES = {1: 'reader', 2: 'found', 3: 'object', 4: 'miss', 5: 'unwind'}
ENTRIES = {'reader': B+0x80e5878, 'found': B+0x80e9f58,
           'object': B+0x80fbb78, 'miss': B+0x8662858, 'unwind': B+0xa15cfdc}


class Input(C.Structure):
    _fields_ = [('arguments', C.c_uint64*8)] + [(n, C.c_uint64) for n in
        ('descriptor', 'thread', 'pointer_base', 'kernel_object',
         'compressor_object', 'special_lock_object')]


class Output(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in
        ('root', 'entry', 'object', 'offset', 'size', 'flags')]
    _fields_ += [(n, C.c_uint32) for n in
        ('found', 'map_return', 'prepare_return', 'phase_count')]


READ = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)
WRITE = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)
EVENT = C.CFUNCTYPE(None, C.c_void_p, C.c_uint, C.POINTER(C.c_uint64))


def load(path):
    with gzip.open(path, 'rt', encoding='utf-8') as f:
        return json.load(f)


class Snapshot:
    def __init__(self, path):
        self.path, self.case = path, load(path)
        self.memory = {p['address']+i: b for p in self.case['blocks']
                       for i, b in enumerate(bytes.fromhex(p['data']))}

    def read(self, address, size):
        return bytes(self.memory[address+i] for i in range(size))

    def uint(self, address, size=8):
        return int.from_bytes(self.read(address, size), 'little')


def integer(memory, address, size=8):
    return int.from_bytes(bytes(memory[address+i] for i in range(size)), 'little')


def common_input(parent, sample, actor):
    """Check that the ordinary caller is shared; only the declared map differs."""
    miss = Snapshot(parent/'apfs-nx-upl-miss'/sample/'reader'/'slice-00'/f'{actor}-input.json.gz')
    found = Snapshot(parent/'apfs-nx-upl-resident'/sample/'found'/'slice-00'/f'{actor}-input.json.gz')
    assert miss.case['registers'] == found.case['registers']
    assert miss.case['sp'] == found.case['sp']
    assert miss.case['architecture'] == found.case['architecture']
    km = miss.case['registers'][0]
    changed = set(range(km+0x10, km+0x20)) | set(range(km+0x30, km+0x34)) | set(range(km+0x38, km+0x40))
    shared = miss.memory.keys() & found.memory.keys()
    differences = [a for a in shared if miss.memory[a] != found.memory[a]]
    assert set(differences) <= changed, [hex(a) for a in differences if a not in changed][:8]
    assert miss.uint(km+0x38) == 0 and found.uint(km+0x38) != 0
    return miss, found, dict(shared_bytes=len(shared),
        map_header_different_bytes=len(differences), caller_arguments_equal=True,
        resident_extra_input_bytes=len(found.memory.keys()-miss.memory.keys()))


def expected_writes(folder, stages, actor, addresses):
    beats = []
    for stage in stages:
        for part in sorted((folder/stage).glob('slice-*')):
            for rw, _pc, address, size, raw in load(part/f'{actor}.json.gz')['accesses']:
                if rw == 'w' and address in addresses:
                    beats.append((address, size, raw))
    return beats


def replay(lib, source, folder, branch, actor, reader_projection):
    c = source.case
    assert c['entry'] == B+0x80fb0a4
    x, t = c['registers'], c['architecture']['tpidr_el1']
    config = Input()
    config.arguments[:] = x[:8]
    config.descriptor, config.thread = x[19], t
    config.pointer_base = x[0] & 0xfffffe0000000000
    config.kernel_object, config.compressor_object = B+0xabe9940, B+0xabe9a40
    config.special_lock_object = source.uint(B+0xab5d048) if branch == 'resident' else 0
    state = dict(source.memory)
    writes, reads, phases, errors = [], [], [], []

    @READ
    def read(_ctx, address, dest, size):
        try:
            raw = bytes(state[address+i] for i in range(size))
            C.memmove(dest, raw, size)
            reads.append((address, size, raw.hex()))
            return 1
        except Exception as e:
            errors.append(repr(e))
            return 0

    @WRITE
    def write(_ctx, address, src, size):
        try:
            assert all(address+i in state for i in range(size))
            raw = C.string_at(src, size)
            state.update((address+i, b) for i, b in enumerate(raw))
            writes.append((address, size, raw.hex()))
            return 1
        except Exception as e:
            errors.append(repr(e))
            return 0

    @EVENT
    def event(_ctx, phase, args):
        phases.append((PHASES[phase], list(args[:8]), len(writes)))

    out = Output()
    status = lib.apfs_nx_upl_map_reference(C.byref(config), read, write, event, None, C.byref(out))
    assert status == 0 and not errors, (status, errors)
    assert out.phase_count == len(phases)
    assert out.size == source.uint(x[2], 4) and out.flags == source.uint(x[6])

    # Expected states are used after C has completed.  Reconstruct each phase
    # from its own input and the prefix of C's independent write sequence.
    stages = ['reader', 'miss', 'unwind'] if branch == 'miss' else ['found', 'object']
    compared, reports = 0, {}
    actual = dict(source.memory)
    cursor = 0
    stack_lo, stack_hi = c['sp']-0x2000, c['sp']+0x2000
    persistent = [a for a in source.memory if not stack_lo <= a < stack_hi]
    outer = [(x[2], 4), (x[3], 8), (x[5], 4), (x[6], 8)]
    expected_folder = folder
    for stage, args, count in phases:
        for address, _size, raw in writes[cursor:count]:
            actual.update((address+i, b) for i, b in enumerate(bytes.fromhex(raw)))
        cursor = count
        if branch == 'resident' and stage == 'reader':
            # The shared reader milestone precedes lookup; the resident tree
            # is an input difference, so compare the lock/call projection.
            expected = reader_projection
            assert args[:2] == expected.case['registers'][:2]
            for address, size in ((x[0]+8, 8), (t+0x204, 4)):
                assert integer(actual, address, size) == expected.uint(address, size)
            reports[stage] = dict(comparison='shared caller reader-lock projection',
                arguments=[hex(v) for v in args[:2]], different_bytes=0)
            continue
        expected = Snapshot(expected_folder/f'{stage}-{actor}.json.gz')
        assert expected.case['entry'] == ENTRIES[stage]
        bad = [a for a in persistent if actual[a] != expected.memory[a]]
        assert not bad, (branch, actor, stage, 'persistent memory', [hex(a) for a in bad[:12]])
        n = len(persistent)
        for address, size in outer:
            assert bytes(actual[address+i] for i in range(size)) == expected.read(address, size), (stage, hex(address))
            n += size
        if stage == 'reader':
            assert args[:2] == expected.case['registers'][:2]
        elif stage == 'found':
            assert args[0] == expected.case['registers'][0] == out.object
            assert out.entry == expected.uint(expected.case['registers'][2])
        elif stage == 'object':
            assert args == expected.case['registers'][:8]
            assert expected.case['registers'][30] == B+0x80fbb60
        else:
            assert args[0] == expected.case['registers'][0]
        compared += n
        reports[stage] = dict(expected=str(expected.path), compared_bytes=n,
            arguments=[hex(v) for v in args[:8 if stage == 'object' else 2 if stage == 'reader' else 1]],
            map_lock=hex(integer(actual, x[0]+8)),
            thread_rw_count=integer(actual, t+0x204, 4), different_bytes=0)

    oracle_beats = expected_writes(folder, stages, actor, {a for a, _, _ in writes})
    assert writes == oracle_beats, (branch, actor, 'persistent write order', writes, oracle_beats)
    assert integer(actual, x[0]+8) == source.uint(x[0]+8)
    assert integer(actual, t+0x204, 4) == source.uint(t+0x204, 4)
    assert integer(actual, x[3]) == 0 and integer(actual, x[5], 4) == 1
    mixed = source.uint(x[19]+0x90)
    assert integer(actual, mixed+0x20) == source.uint(mixed+0x20)
    assert bytes(actual[x[1]+i] for i in range(4096)) == source.read(x[1], 4096)
    if branch == 'resident':
        assert out.found and not out.map_return and not out.prepare_return
        assert integer(actual, out.object+0x28, 4) == source.uint(out.object+0x28, 4)+1
        assert integer(actual, out.object+0x7c, 4) == source.uint(out.object+0x7c, 4) | 0x100000
        assert integer(actual, out.object+0x10) == source.uint(out.object+0x10)
    else:
        assert not out.found and out.map_return == 5 and out.prepare_return == 0xe00002de
        assert integer(actual, mixed+0x18) == 48
    return dict(input=str(source.path), phases=reports, lookup_found=bool(out.found),
        lookup_root=hex(out.root), lookup_entry=hex(out.entry), object=hex(out.object),
        object_offset=out.offset, size=out.size, original_flags=hex(out.flags),
        map_return=out.map_return if branch == 'miss' else None,
        prepare_return=hex(out.prepare_return) if branch == 'miss' else None,
        compared_persistent_and_output_bytes=compared, different_bytes=0,
        exact_relevant_write_order=True,
        actual_reads=[[hex(a), n, raw] for a, n, raw in reads],
        actual_writes=[[hex(a), n, raw] for a, n, raw in writes],
        map_and_object_locks_restored=True, thread_rw_count_restored=True,
        payload_unchanged=True, upl_published=False)


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve()/'apfs_nx_upl_map_reference.so'
    subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
        '-shared', '-fPIC', str(HERE/'apfs_nx_upl_map_reference.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    lib.apfs_nx_upl_map_reference.argtypes = [C.POINTER(Input), READ, WRITE, EVENT,
        C.c_void_p, C.POINTER(Output)]
    lib.apfs_nx_upl_map_reference.restype = C.c_int
    reports = {}
    for sample in ('vm', '8g'):
        reports[sample] = {}
        for actor in ('target', 'C'):
            miss, resident, shared = common_input(args.parent, sample, actor)
            projection = Snapshot(args.parent/'apfs-nx-upl-miss'/sample/f'reader-{actor}.json.gz')
            reports[sample][actor] = dict(common_input=shared)
            for branch, source in (('miss', miss), ('resident', resident)):
                folder = args.parent/f'apfs-nx-upl-{branch}'/sample
                r = replay(lib, source, folder, branch, actor, projection)
                reports[sample][actor][branch] = r
                print(sample, actor, branch, 'lookup', r['lookup_found'],
                    'writes', len(r['actual_writes']), 'different_bytes', r['different_bytes'], flush=True)
    report = dict(status='PASS_APFS_NX_UPL_MAP_REFERENCE', reports=reports,
        coverage=['same saved ordinary 4 KiB caller, vm/8g and target/C',
            'empty tree and one software resident map entry',
            'shared map lock and lookup, ordinary packed object and offset',
            'returned memory type, true_share, object reference, exclusive lock',
            'exact eight vm_object_iopl_request arguments and lock restoration',
            'KERN_FAILURE 5, no UPL, MixedData length 56 to 48, prepare e00002de',
            'all input bytes outside private execution stack plus caller output slots',
            'exact relevant write sequence including transient object lock owner'],
        boundary='readable ordinary software map model; resident stops at vm_object_iopl_request entry',
        excluded=['multi-entry trees and submaps', 'lock contention and waiters',
            'special objects/options', 'UPL creation, physical wiring, prepare completion and I/O'],
        source=['apfs-nx-upl-miss/{vm,8g}/{reader,miss,unwind}',
                'apfs-nx-upl-resident/{vm,8g}/{found,object}'],
        new_samples=0, kc_executed=False, hardware_input=False)
    (args.output/'compact.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(report['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE)
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-upl-map-reference')
    run(p.parse_args())
