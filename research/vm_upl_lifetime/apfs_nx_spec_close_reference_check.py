"""Compare the independent XNU close projection with archived APFS close runs.

Inputs come from the saved vnode_close entry and the original declarations
for the vnode operation ordinals, uncontended devsw cache and registered driver.
The two caller controls explicitly supply d_close results. The saved live
driver branch remains a pending call at its missing BSD-client boundary.
"""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
LIVE = HERE.parents[3] / 'sptm-boot-region-transition-live'
B = 0xfffffe0000000000
VNODE_CLOSE = B + 0x81a9740
CLOSE_DESC = B + 0xab37bf0
INACTIVE_DESC = B + 0xab37c30
KERNPROC = B + 0x7ad6100
DEV_HEAD = B + 0xab3dcb8
DEV_VIEW = B + 0x7ae46e0
BDEVSW = B + 0xab3bb78
DRIVER_RETURN = B + 0x81e096c
DRIVER_LOCKS = B + 0xadf6078
MINOR_TABLE = B + 0xadf6068
DRIVER_CLIENT = B + 0xa15ac44

READ = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)
WRITE = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)
EVENT = C.CFUNCTYPE(None, C.c_void_p, C.c_uint)


class Inputs(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in (
        'vnode', 'flags', 'context', 'thread', 'close_desc', 'inactive_desc',
        'kernproc_cell', 'devsw_head', 'devsw_view', 'bdevsw',
    )]


class Outputs(C.Structure):
    _fields_ = [
        ('spec_close', C.c_uint64),
        ('inactive', C.c_uint64),
        ('driver', C.c_uint64),
        ('driver_args', C.c_uint64 * 4),
        ('flush_result', C.c_uint64),
        ('result', C.c_int32),
        ('returned', C.c_uint32),
    ]


def load(path):
    with gzip.open(path, 'rt') as file:
        return json.load(file)


def memory(frame):
    return {
        block['address'] + index: byte
        for block in frame['blocks']
        for index, byte in enumerate(bytes.fromhex(block['data']))
    }


def read(state, address, size):
    return bytes(state[address + offset] for offset in range(size))


def value(state, address, size=8):
    return int.from_bytes(read(state, address, size), 'little')


def saved_input(root, stage, actor):
    return load(root / stage / 'slice-00' / f'{actor}-input.json.gz')


def declare(state, source, address, size):
    data = read(source, address, size)
    for offset, byte in enumerate(data):
        cell = address + offset
        assert cell not in state or state[cell] == byte, hex(cell)
        state[cell] = byte


def prepare(root, actor, handoff=None):
    if handoff is None:
        entry = saved_input(root, 'ordinal', actor)
        state = memory(entry)
    else:
        entry, state = handoff
    assert entry['entry'] == VNODE_CLOSE
    vnode, flags, context = entry['registers'][:3]
    thread = entry['architecture']['tpidr_el1']
    spec = value(state, vnode + 0x78)
    assert value(state, spec + 0x1c, 4) == 1
    config = Inputs(vnode, flags, context, thread, CLOSE_DESC, INACTIVE_DESC, KERNPROC,
                    DEV_HEAD, DEV_VIEW, BDEVSW)

    # Copy only declarations supplied independently by the original runner.
    vops = memory(saved_input(root, 'spec', actor))
    for descriptor in (CLOSE_DESC, INACTIVE_DESC):
        declare(state, vops, descriptor, 4)
    cache, lock_slots = lock_inventory(root, actor, state, context)

    dev = value(state, spec + 0x18, 4)
    route = BDEVSW + (dev >> 24) * 0x38 + 8
    declare(state, memory(saved_input(root, 'driver', actor)), route, 8)
    regions = {
        'vnode': (vnode, 0x100),
        'specinfo': (spec, 0x20),
        'devsw_locks': (DEV_HEAD, 16),
        'devsw_cache': (cache, 192),
        'first_lock_slot': (lock_slots[0], 48),
        'second_lock_slot': (lock_slots[1], 48),
    }
    return entry, config, state, regions


def lock_inventory(root, actor, state, context=None):
    """Declare the saved empty device queue and its two per-CPU slots."""
    locks = memory(saved_input(root, 'locked', actor))
    if context is not None:
        declare(state, locks, context, 8)
    for address, size in ((DEV_HEAD, 16), (DEV_VIEW, 8)):
        declare(state, locks, address, size)
    zone = value(state, DEV_VIEW)
    declare(state, locks, zone + 0x40, 8)
    cache = value(state, zone + 0x40)
    declare(state, locks, cache, 192)

    count = value(state, cache + 4, 2)
    entries = value(state, cache + 8)
    assert count >= 2 and value(state, cache + 6, 2) == 0
    lock_slots = tuple(value(state, entries + 8 * (count - offset)) for offset in (1, 2))
    for slot in lock_slots:
        declare(state, locks, slot, 48)
    return cache, lock_slots


def memory_callbacks(state):
    errors = []

    @READ
    def reader(_context, address, dest, size):
        try:
            C.memmove(dest, read(state, address, size), size)
            return 1
        except Exception as error:
            errors.append(('read', hex(address), size, str(error)))
            return 0

    @WRITE
    def writer(_context, address, source, size):
        try:
            assert all(address + offset in state for offset in range(size))
            for offset, byte in enumerate(C.string_at(source, size)):
                state[address + offset] = byte
            return 1
        except Exception as error:
            errors.append(('write', hex(address), size, str(error)))
            return 0

    return reader, writer, errors


def model(lib, config, before, regions, driver_result, *, return_state=False):
    state = dict(before)
    events = {}
    reader, writer, errors = memory_callbacks(state)

    @EVENT
    def event(_context, phase):
        try:
            assert phase not in events
            names = ('vnode', 'specinfo') if phase == 1 else regions
            events[phase] = {name: read(state, *regions[name]) for name in names}
        except Exception as error:
            errors.append(('event', phase, str(error)))

    result = None if driver_result is None else C.byref(C.c_int32(driver_result))
    output = Outputs()
    status = lib.apfs_nx_spec_close_reference(C.byref(config), result, reader, writer,
                                              event, None, C.byref(output))
    assert status == 0 and not errors, (status, errors)
    assert bool(output.returned) == (driver_result is not None)
    assert list(events) == list(range(1, 7 if driver_result is None else 9)), list(events)
    if return_state:
        return output, events, state
    return output, events


def compare(root, actor, stage, snapshot, regions, reports):
    path = root / f'{stage}-{actor}.json.gz'
    frame = load(path)
    state = memory(frame)
    for name, actual in snapshot.items():
        expected = read(state, *regions[name])
        if actual != expected:
            first = next(index for index, (a, b) in enumerate(zip(actual, expected)) if a != b)
            raise AssertionError((stage, name, hex(first), actual.hex(), expected.hex()))
    reports[stage] = sum(len(region) for region in snapshot.values())
    return frame, state


def compare_inactive(root, actor, stage, out, snapshot, config):
    trace = load(root / stage / 'slice-00' / f'{actor}.json.gz')
    local_flags = snapshot['vnode'][0x58:0x5a].hex()
    iocount = int.from_bytes(snapshot['vnode'][0x64:0x68], 'little')
    accesses = trace['accesses']
    lflag_write = next(
        index for index, (op, _, address, size, data) in enumerate(accesses)
        if (op, address, size, data) == ('w', config.vnode + 0x58, 2, local_flags)
    )
    inactive_dispatch = next(
        index for index, (op, _, _, size, data) in enumerate(accesses)
        if (op, size, data) == ('r', 8, out.inactive.to_bytes(8, 'little').hex())
    )
    iocount_write = next(
        index for index, (op, _, address, size, data) in enumerate(accesses)
        if (op, address, size, data) ==
        ('w', config.vnode + 0x64, 4, (iocount - 1).to_bytes(4, 'little').hex())
    )
    assert lflag_write < inactive_dispatch < iocount_write
    if 'trace' in trace:
        assert out.inactive in trace['trace']


def run_case(lib, root, actor):
    entry, config, before, regions = prepare(root, actor)
    # Execute all controls before opening any expected output.
    pending, events = model(lib, config, before, regions, None)
    controls = {code: model(lib, config, before, regions, code) for code in (0, 6)}
    reports = {}
    stages = (
        ('spec', pending.spec_close), ('locked', B + 0x81e086c),
        ('unlocked', B + 0x81e08b8), ('flushed', B + 0x81e08f8),
        ('route', B + 0x81e0950), ('driver', pending.driver),
    )
    for phase, (stage, pc) in enumerate(stages, 1):
        frame, state = compare(root, actor, stage, events[phase], regions, reports)
        assert frame['entry'] == pc, stage
        regs = frame['registers']
        if stage == 'spec':
            args = regs[0]
            assert [value(state, args), value(state, args + 8),
                    value(state, args + 16, 4), value(state, args + 24)] == [
                        config.close_desc, config.vnode, config.flags, config.context]
        elif stage == 'flushed':
            assert regs[0] == pending.flush_result
        elif stage == 'driver':
            assert regs[:4] == list(pending.driver_args) and regs[30] == DRIVER_RETURN

    # The live driver path changes IOMedia's two locks. The spec lock stays held
    # and vnode_put remains pending at both of the original driver stops.
    frame, state = compare(root, actor, 'missing-lock', events[6], regions, reports)
    assert frame['entry'] == B + 0xa15aa7c and DRIVER_LOCKS not in state
    frame, state = compare(root, actor, 'client', events[6], regions, reports)
    assert frame['entry'] == DRIVER_CLIENT and 'driver_return_input' not in frame
    assert frame['registers'] == load(root / f'{actor}.json.gz')['registers']
    for path in sorted((root / 'client').glob('slice-*')):
        execution = load(path / f'{actor}.json.gz')
        assert execution['stop'] != DRIVER_RETURN
        assert DRIVER_RETURN not in execution.get('trace', ())
    minor_index = pending.driver_args[0] & 0xffffff
    assert minor_index == 0
    minor = value(state, value(state, value(state, MINOR_TABLE)))
    assert minor == frame['registers'][22] and value(state, minor, 1) & 5 == 1
    assert value(state, minor + 0x20) == 512 and value(state, minor + 16)
    assert not value(state, minor + 8)
    assert all(value(state, value(state, DRIVER_LOCKS + offset) + 8)
               for offset in (0, 8))

    for code, (out, control_events) in controls.items():
        assert all(control_events[phase] == matching for phase, matching in events.items())
        stage = 'error-closed' if code else 'ok-closed'
        compare_inactive(root, actor, stage, out, control_events[7], config)
        frame, _ = compare(root, actor, stage, control_events[8], regions, reports)
        regs = frame['registers']
        assert regs[0] == out.result == code
        assert regs[19:31] == entry['registers'][19:31]
        assert frame['sp'] == entry['sp'] and frame['entry'] == entry['registers'][30]

    return {
        'pending_driver_pc': hex(pending.driver),
        'driver_abi': [hex(arg) for arg in pending.driver_args],
        'driver_stopped_at': hex(DRIVER_CLIENT),
        'driver_returned': bool(pending.returned),
        'vnode_close_returns': [out.result for out, _ in controls.values()],
        'vnode_close_return_pc': hex(entry['registers'][30]),
        'projection_bytes': reports,
    }


def bind(lib):
    function = lib.apfs_nx_spec_close_reference
    function.argtypes = [
        C.POINTER(Inputs), C.POINTER(C.c_int32), READ, WRITE, EVENT, C.c_void_p,
        C.POINTER(Outputs),
    ]
    function.restype = C.c_int


def run(args):
    reports = {}
    with TemporaryDirectory(prefix='apfs-nx-spec-close-reference-') as tmp:
        library = Path(tmp) / 'reference.so'
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            str(HERE / 'apfs_nx_spec_close_reference.c'), '-o', str(library),
        ], check=True)
        lib = C.CDLL(str(library))
        bind(lib)
        for sample in args.samples:
            reports[sample] = {
                actor: run_case(lib, args.expected / sample, actor) for actor in ('target', 'C')
            }
            result = reports[sample]['target']
            print(f"{sample} target/C: d_close pending at {result['driver_stopped_at']}; "
                  f"vnode_close controls {result['vnode_close_returns']} at "
                  f"{result['vnode_close_return_pc']}", flush=True)
    status = 'PASS_APFS_NX_SPEC_CLOSE_REFERENCE'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps({'status': status, 'reports': reports}, indent=2) + '\n',
                               encoding='utf-8')
    print(status, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected', type=Path, default=LIVE / 'apfs-nx-volume-close')
    parser.add_argument('--samples', nargs='+', choices=('vm', '8g'), default=('vm', '8g'))
    parser.add_argument('--output', type=Path, help='Optional JSON report file.')
    run(parser.parse_args())
