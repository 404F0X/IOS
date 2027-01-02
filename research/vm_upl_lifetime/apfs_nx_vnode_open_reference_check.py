"""Compare the normal open reference handoff with retained software runs.

The registration entry supplies backing memory. The saved call inputs
provide path selection, the two open results and the cold deallocation
level. Only the C model updates the vnode, thread and open output.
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
BASE = 0xfffffe0000000000
DEALLOC_LEVEL = BASE + 0xabed448
GET, REF, PUBLISH, PUT, SPEC, SET_MOUNTED, CLEAR_MOUNTED = range(1, 8)

READ = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)
WRITE = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)


class OpenInput(C.Structure):
    _fields_ = [
        ('vnode', C.c_uint64),
        ('thread', C.c_uint64),
        ('nameidata', C.c_uint64),
        ('attributes', C.c_uint64),
        ('output_slot', C.c_uint64),
        ('fmode', C.c_uint32),
        ('vn_open_result', C.c_int32),
        ('d_open_result', C.c_int32),
    ]


def bind(lib):
    """Bind the stage API before invoking the reference model."""
    model = lib.apfs_nx_vnode_open_reference
    model.argtypes = [C.c_uint, C.POINTER(OpenInput), READ, WRITE, C.c_void_p]
    model.restype = C.c_int


def load(path):
    with gzip.open(path, 'rt') as handle:
        return json.load(handle)


def case_memory(frame):
    return {
        block['address'] + offset: byte
        for block in frame['blocks']
        for offset, byte in enumerate(bytes.fromhex(block['data']))
    }


def read(state, address, size):
    return bytes(state[address + i] for i in range(size))


def value(state, address, size=8):
    return int.from_bytes(read(state, address, size), 'little')


def slice_path(directory, phase, actor, entry=False):
    suffix = '-input' if entry else ''
    return directory / phase / 'slice-00' / f'{actor}{suffix}.json.gz'


def execute(model, stage, config, state):
    accesses = []
    errors = []

    @READ
    def rd(_context, address, target, size):
        try:
            data = read(state, address, size)
            C.memmove(target, data, size)
            accesses.append(('r', address, size, data))
            return 1
        except KeyError as error:
            errors.append(('read', hex(address), size, error))
            return 0

    @WRITE
    def wr(_context, address, source, size):
        try:
            read(state, address, size)
            data = C.string_at(source, size)
            state.update((address + i, byte) for i, byte in enumerate(data))
            accesses.append(('w', address, size, data))
            return 1
        except KeyError as error:
            errors.append(('write', hex(address), size, error))
            return 0

    status = model(stage, C.byref(config), rd, wr, None)
    assert status == 1 and not errors, (stage, status, errors)
    return accesses


def compare(phase, accesses, oracles, state, regions, output_slot, cleared=(), expected_x0=0):
    def comparable(kind, address, size):
        return (address >= BASE or address == output_slot) and not (
            kind == 'w' and any(
                start <= address and address + size <= start + length
                for start, length in cleared
            )
        )

    seen = [
        op for op in accesses
        if comparable(*op[:3])
    ]
    expected = [
        (kind, address, size, bytes.fromhex(data))
        for oracle in oracles
        for kind, _, address, size, data in oracle['accesses']
        if comparable(kind, address, size)
    ]
    assert len(seen) == len(expected), (phase, len(seen), len(expected))
    for i, (got, want) in enumerate(zip(seen, expected)):
        assert got == want, (phase, i, got, want)

    result = oracles[-1]
    assert result['frame']['x'][0] == expected_x0
    oracle_memory = case_memory(result)
    comparable_regions = set(regions) | set(cleared)
    comparable_regions.update((address, size) for kind, address, size, _ in seen if kind == 'w')
    for address, size in comparable_regions:
        got, want = read(state, address, size), read(oracle_memory, address, size)
        assert got == want, (phase, hex(address), size, got.hex(), want.hex())
    return len(seen)


def _calculate_open(lib, live, profile, actor, observe=None, *, d_open_result=None):
    registration = live / 'apfs-nx-volume-register' / profile
    lookup = live / 'apfs-nx-volume-lookup' / profile
    close = live / 'apfs-nx-volume-close' / profile
    inner = load(registration / f'{actor}.json.gz')
    start_get = load(slice_path(lookup, 'get', actor, entry=True))
    assert inner['entry'] == BASE + 0x81cb5ac
    assert start_get['entry'] == BASE + 0x81a50d4

    state = case_memory(inner)
    registers = inner['registers']
    vnode = start_get['registers'][0]
    thread = inner['architecture']['tpidr_el1']
    nameidata, fmode_address, attrs = registers[:3]
    output_slot = registers[19]
    assert vnode == int(inner['volume_input']['device_vnode'], 16)
    if d_open_result is None:
        start_spec = load(slice_path(close, 'open-count', actor, entry=True))
        assert start_spec['entry'] == BASE + 0x81e0ce8
        assert start_spec['registers'][24] == vnode + 0x78
        d_open_result = start_spec['registers'][0]
    assert value(state, vnode + 0x70, 2) == 3
    # -1 marks an unobserved vn_open result. Only a separate continuation
    # below can supply the wrapper result. d_open cannot supply it directly.
    config = OpenInput(
        vnode, thread, nameidata, attrs, output_slot,
        value(state, fmode_address, 4), -1, d_open_result,
    )
    model = lib.apfs_nx_vnode_open_reference
    open_count_address = value(state, vnode + 0x78) + 0x1c

    def step(stage, backing):
        accesses = execute(model, stage, config, backing)
        if observe is not None:
            observe(stage, config, backing, accesses)

    if observe is not None:
        observe(None, config, state, ())
    step(GET, state)

    # The separately recorded d_open tail branches from the get state.
    spec_state = state.copy()
    step(SPEC, spec_state)
    if config.d_open_result:
        # Do not consume the unrelated successful vn_open continuation.
        assert spec_state == state
        return config, spec_state
    open_count = read(spec_state, open_count_address, 4)

    start_open = load(slice_path(lookup, 'opened', actor, entry=True))
    assert start_open['entry'] == BASE + 0x81a96ec and start_open['registers'][0] == 0
    config.vn_open_result = start_open['registers'][0]
    step(REF, state)
    assert value(state, nameidata + 0x28) == 0
    state.update((nameidata + 0x28 + i, byte) for i, byte in enumerate(vnode.to_bytes(8, 'little')))
    step(PUBLISH, state)
    assert value(state, output_slot) == vnode

    step(SET_MOUNTED, state)
    declare_level = load(slice_path(lookup, 'released', actor, entry=True))
    assert declare_level['entry'] == BASE + 0x819e1e8
    level_bytes = read(case_memory(declare_level), DEALLOC_LEVEL, 4)
    state.update((DEALLOC_LEVEL + i, byte) for i, byte in enumerate(level_bytes))
    step(PUT, state)
    state.update((open_count_address + i, byte) for i, byte in enumerate(open_count))
    return config, state


def open_snapshot(lib, live, profile, actor, *, d_open_result=None):
    """Return state after registration, or at spec_open rejection before unlock.

    Only the separately computed si_opencount crosses from the SPEC branch.
    The returned byte dictionary supports CLEAR_MOUNTED and GET before close.
    """
    return _calculate_open(lib, live, profile, actor, d_open_result=d_open_result)


def run_case(lib, live, profile, actor):
    lookup = live / 'apfs-nx-volume-lookup' / profile
    close = live / 'apfs-nx-volume-close' / profile
    stages = {
        GET: ('get', lookup, ('get',)),
        SPEC: ('spec_open_count', close, ('open-count',)),
        REF: ('ref', lookup, ('ref',)),
        PUBLISH: ('publish', lookup, ('opened',)),
        SET_MOUNTED: ('set_mounted', lookup, ('put',)),
        PUT: ('put', lookup, ('level', 'released')),
    }
    compared = {}
    history = []
    spec_counts = []

    def observe(stage, config, state, accesses):
        vnode = config.vnode
        spec = value(state, vnode + 0x78)
        if stage not in (SPEC, SET_MOUNTED):
            history.append(tuple(value(state, vnode + off, 4) for off in (0x60, 0x64, 0xb0)))
        if stage in (None, SPEC):
            spec_counts.append(value(state, spec + 0x1c, 4))
        if stage is None:
            return

        regions = [(vnode, 0x100), (config.thread + 0x1a8, 4)]
        cleared = []
        if stage in (SPEC, SET_MOUNTED):
            regions.append((spec, 0x20))
        if stage == PUBLISH:
            regions.append((config.output_slot, 8))
            cleared = [
                (addr, value(state, value(state, BASE + view) + 0x34, 2))
                for addr, view in ((config.attributes, 0x7ad97e0), (config.nameidata, 0x7ad8d20))
            ]

        name, root, phases = stages[stage]
        oracles = [load(slice_path(root, phase, actor)) for phase in phases]
        output_slot = config.output_slot
        expected_x0 = 0
        if stage == SET_MOUNTED:
            # The retained slice ends at the following vnode_put entry.
            # The wrapper's output slot is read by the surrounding caller.
            assert oracles[-1]['frame']['pc'] == BASE + 0x81a1b24
            output_slot = None
            expected_x0 = vnode
        compared[name] = compare(name, accesses, oracles, state, regions,
                                 output_slot, cleared, expected_x0)

    config, state = _calculate_open(lib, live, profile, actor, observe)
    spec = value(state, config.vnode + 0x78)
    assert history == [(0, 0, 0), (0, 1, 0), (1, 1, 1), (1, 1, 1), (1, 0, 1)]
    assert spec_counts == [0, 1] and value(state, spec + 0x1c, 4) == spec_counts[-1]
    print(f'{profile}/{actor} mode=0x{config.fmode:x} use/io/write={history} '
          f'si_opencount={tuple(spec_counts)} accesses={compared}', flush=True)
    return sum(compared.values())


def run(live):
    with TemporaryDirectory(prefix='apfs-vnode-open-reference-') as tmp:
        library = Path(tmp) / 'reference.so'
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            str(HERE / 'apfs_nx_vnode_open_reference.c'), '-o', str(library),
        ], check=True)
        lib = C.CDLL(str(library))
        bind(lib)
        total = sum(run_case(lib, live, profile, actor)
                    for profile in ('vm', '8g') for actor in ('target', 'C'))
    print(f'PASS_APFS_NX_VNODE_OPEN_REFERENCE {total} ordered accesses across four runs', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=LIVE)
    run(parser.parse_args().live)
