"""Join the readable XNU close and APFS unload/VFS return on one offline bus.

The open model owns the vnode and specinfo. The separate APFS teardown
frame supplies the outer stack and device list. The close controller uses
the computed objects, two explicit driver results and declarations from
spec.prepare. A separate empty-table case starts at the VFS epilogue.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_nx_spec_close_reference_check as spec
import apfs_nx_vnode_open_reference_check as opening
from apfs_nx_spec_close_reference_check import B, HERE, LIVE, READ, WRITE, load, memory, read, value

ALLOC_VIEW, FREE_VIEW = B + 0x7f6c230, B + 0x7f6c2b0
LIST, COUNT, ACCOUNTING = B + 0xae14950, B + 0xae14990, B + 0xae14de0
AT_COUNT_LOCK = B + 0xa71be7c
VFS_RETURN = B + 0xa781abc
SENTINEL = B + 0xa708eec
U = C.c_uint64


class Frame(C.Structure):
    _fields_ = [('pc', U), ('sp', U), ('x', U * 31)]


def bind(lib):
    opening.bind(lib)
    spec.bind(lib)
    step = lib.apfs_nx_mount_error_step
    step.argtypes = [C.POINTER(Frame), U, READ, WRITE, C.c_void_p]
    step.restype = C.c_int


def advance(lib, frame, thread, state):
    accesses, errors = [], []

    @READ
    def rd(_ctx, address, dest, size):
        try:
            data = read(state, address, size)
            C.memmove(dest, data, size)
            accesses.append(('r', address, size, data.hex()))
            return 1
        except Exception as exc:
            errors.append(('read', hex(address), size, repr(exc)))
            return 0

    @WRITE
    def wr(_ctx, address, src, size):
        try:
            data = C.string_at(src, size)
            if not all(address + i in state for i in range(size)):
                raise KeyError(address)
            for i, byte in enumerate(data):
                state[address + i] = byte
            accesses.append(('w', address, size, data.hex()))
            return 1
        except Exception as exc:
            errors.append(('write', hex(address), size, repr(exc)))
            return 0

    start = frame.pc
    status = lib.apfs_nx_mount_error_step(C.byref(frame), thread, rd, wr, None)
    assert not errors and status == 0, (hex(start), status, errors, accesses[-2:])
    return accesses


def project(frame, state, regions, accesses):
    return (frame.pc, frame.sp, list(frame.x),
            {key: read(state, *span) for key, span in regions.items()}, accesses)


def expected_accesses(root, actor, label, sp):
    records = []
    for part in sorted((root / label).glob('slice-*')):
        records.extend(load(part / f'{actor}.json.gz')['accesses'])
    if label.endswith('-unlinked'):
        # Diagnostic output precedes the first device-count lock.
        first = next(i for i, event in enumerate(records) if event[1] == AT_COUNT_LOCK)
        records = records[first:]
    if label.endswith('-released'):
        # Nested allocator stack saves do not belong to the caller projection.
        records = [event for event in records if event[2] >= sp]
    return [(kind, a, n, data) for kind, _pc, a, n, data in records]


def compare(root, actor, label, projection, regions, sp):
    pc, after_sp, regs, snapshots, accesses = projection
    expected = load(root / f'{label}-{actor}.json.gz')
    assert (pc, after_sp) == (expected['entry'], expected['sp']), label
    saved = expected['registers']
    assert regs[19:31] == saved[19:31], label
    if label.endswith('-unlinked'):
        assert regs[:2] == saved[:2], label
    elif not label.endswith('-released'):
        assert regs[0] == saved[0], label
    if snapshots:
        state = memory(expected)
        for role, actual in snapshots.items():
            assert read(state, *regions[role]) == actual, (label, role)
    if accesses is not None:
        reference = expected_accesses(root, actor, label, sp)
        for i, (actual, wanted) in enumerate(zip(accesses, reference)):
            assert actual == wanted, (label, i, actual, wanted)
        assert len(accesses) == len(reference), (label, len(accesses), len(reference))
    return len(accesses or [])


def run_control(lib, entry, config, initial, regions, code):
    out, _, state = spec.model(lib, config, initial, regions, code, return_state=True)
    if not out.returned:
        # No fabricated callback, no simulated unload or return.
        assert code is None and out.driver
        return None
    x = (U * 31)(*entry['registers'][:31])
    x[0] = out.result
    f = Frame(x[30], entry['sp'], x)
    node = value(state, LIST + 16)
    assert node == x[19] and value(state, node + 16) == config.vnode
    zone, stats = value(state, ALLOC_VIEW), value(state, ALLOC_VIEW + 8)
    cache = value(state, zone + 0x40)
    assert value(state, zone + 0x34, 2) == 96 and value(state, ALLOC_VIEW + 44, 4) & 0xfffff8 == 96
    regions = dict(regions, head=(LIST + 16, 8), count=(COUNT, 4),
                   registry_lock=(value(state, LIST), 16), count_lock=(value(state, LIST + 40), 16),
                   device_record=(node, 96), accounting=(ACCOUNTING, 8), stats=(stats, 16),
                   zone_cache=(cache, 192), free_slots=(value(state, cache + 16), 8),
                   preemption=(config.thread + 0x1a8, 4))
    snapshots = {'closed': project(f, state, regions, None)}
    for name in ('unlinked', 'released', 'return'):
        if name == 'released':
            # Same cold declaration as apfs_nx_volume_detach_check.free_view.
            # Bind only the allocation view's zone and stats. No teardown
            # result, cache position or recorded write is used as input.
            assert f.x[0] == FREE_VIEW
            spec.declare(state, {FREE_VIEW + i: state[ALLOC_VIEW + i] for i in range(16)},
                         FREE_VIEW, 16)
        accesses = advance(lib, f, config.thread, state)
        snapshots[name] = project(f, state, regions, accesses)
    assert f.pc == SENTINEL and f.x[0] == entry['registers'][27]
    assert value(state, ACCOUNTING) == value(initial, ACCOUNTING) - 96
    assert value(state, COUNT, 4) == value(initial, COUNT, 4) - 1
    assert not value(state, LIST + 16) and not any(read(state, node, 96))
    assert value(state, value(state, cache + 16)) == node
    return snapshots, regions


def close_entry(lib, live, sample, actor, *, d_open_result=None):
    opened, state = opening.open_snapshot(lib, live, sample, actor, d_open_result=d_open_result)
    assert not opened.d_open_result, 'a rejected d_open cannot enter mount teardown'
    vp = opened.vnode
    device = value(state, vp + 0x78)
    assert value(state, device + 16) & 1 and value(state, device + 28, 4) == 1
    assert [value(state, vp + k, 4) for k in (0x60, 0x64, 0xb0)] == [1, 0, 1]

    # The middle APFS work is a separate retained run. Only the vnode and
    # specinfo cross from the independent open implementation. The recorded
    # recirculation case predates the separate successful d_open tail.
    parent = live / 'apfs-nx-volume-recirculate' / sample
    caller = load(parent / f'returned-{actor}.json.gz')
    bus = memory(caller)
    assert caller['entry'] == B + 0xa71bdec
    assert caller['architecture']['tpidr_el1'] == opened.thread
    assert value(bus, caller['registers'][19] + 16) == vp
    assert value(bus, device + 28, 4) == 0
    for address, n in ((vp, 0x100), (device, 0x20)):
        prior = read(bus, address, n)
        calculated = read(state, address, n)
        shared = n if address == vp else n - 4
        assert prior[:shared] == calculated[:shared]
        bus.update(enumerate(calculated, address))
    frame = Frame(caller['entry'], caller['sp'], (U * 31)(*caller['registers'][:31]))
    accesses = advance(lib, frame, opened.thread, bus)
    recorded = load(parent / 'close' / 'slice-00' / f'{actor}.json.gz')
    expected = [(op, a, size, data) for op, _, a, size, data in recorded['accesses'] if a >= B]
    assert accesses == expected, 'device selection, mounted flag or I/O reacquisition diverged'
    assert value(bus, vp + 0x5b, 1) == 2 and value(bus, vp + 0x64, 4) == 1
    assert value(bus, device + 16) & 1 == 0

    # Compare the produced call against the recorded vnode_close entry,
    # then pass the produced frame and bus into the independent XNU model.
    root = live / 'apfs-nx-volume-close' / sample
    observed = spec.saved_input(root, 'ordinal', actor)
    regs = list(frame.x)
    assert (frame.pc, frame.sp) == (observed['entry'], observed['sp'])
    assert regs[:3] == observed['registers'][:3] and regs[19:] == observed['registers'][19:31]
    seen = memory(observed)
    for address, n in ((vp, 0x100), (device, 0x20), (opened.thread + 0x1a8, 4)):
        assert read(bus, address, n) == read(seen, address, n)
    entry = dict(entry=frame.pc, sp=frame.sp, registers=regs, architecture=caller['architecture'])
    return (entry, bus), len(accesses)


def run_case(lib, live, sample, actor):
    root = live / 'apfs-nx-volume-close' / sample
    handoff, reacquire = close_entry(lib, live, sample, actor)
    entry, config, initial, regions = spec.prepare(root, actor, handoff)
    assert run_control(lib, entry, config, initial, regions, None) is None
    controls = {prefix: run_control(lib, entry, config, initial, regions, code)
                for prefix, code in [('ok', 0), ('error', 6)]}
    counts = []
    for prefix, (snapshots, spans) in controls.items():
        for label, snap in snapshots.items():
            counts.append(compare(root, actor, prefix + '-' + label, snap, spans, entry['sp']))
    # Both callers must agree on the returned value and all the projected
    # memory. The two different vnode_close results must survive the join.
    ok, error = (controls[key][0] for key in ('ok', 'error'))
    assert (ok['closed'][2][0], error['closed'][2][0]) == (0, 6)
    assert ok['return'][2][0] == error['return'][2][0] == 1
    assert ok['return'][3] == error['return'][3]
    return reacquire + sum(counts)


def run_empty(lib, root, actor):
    case = load(root / f'cleaned-{actor}.json.gz')
    assert case['entry'] == VFS_RETURN
    frame = Frame(case['entry'], case['sp'], (U * 31)(*case['registers'][:31]))
    state = memory(case)
    assert value(state, LIST + 16) == 0
    accesses = advance(lib, frame, case['architecture']['tpidr_el1'], state)
    assert frame.pc == SENTINEL and frame.x[0] == case['registers'][27]
    return compare(root, actor, 'returned', project(frame, state, {}, accesses), {}, case['sp'])


def run(live, samples):
    total = 0
    with TemporaryDirectory(prefix='apfs-mount-error-') as tmp:
        library = Path(tmp) / 'reference.so'
        subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared',
                        '-fPIC', str(HERE / 'apfs_nx_vnode_open_reference.c'),
                        str(HERE / 'apfs_nx_spec_close_reference.c'),
                        str(HERE / 'apfs_nx_mount_error_reference.c'), '-o', str(library)], check=True)
        lib = C.CDLL(str(library))
        bind(lib)
        for name in samples:
            for actor in ('target', 'C'):
                joined = run_case(lib, live, name, actor)
                empty = run_empty(lib, live / 'apfs-nx-volume-vfs-return' / name, actor)
                print(f'{name}/{actor} pending -> stop, close 0/6 -> VFS 1/1; '
                      f'ordered accesses {joined} joined + {empty} empty', flush=True)
                total += joined + empty
    print(f'PASS_APFS_NX_MOUNT_ERROR_REFERENCE {total} projected accesses')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=LIVE)
    parser.add_argument('--samples', nargs='+', choices=('vm', '8g'), default=('vm', '8g'))
    args = parser.parse_args()
    run(args.live, args.samples)
