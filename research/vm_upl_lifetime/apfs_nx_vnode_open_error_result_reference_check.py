"""Check APFS registration rollback from its vnode_open errno continuation.

Carry the state computed by the independent wrapper. The free view is declared
from the registration allocation binding. The first outer diagnostic is a stop,
before logging or later mount work.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_nx_vnode_decline_reference_check as decline
import apfs_nx_vnode_open_reference_check as opening


HERE = Path(__file__).resolve().parent
B = opening.BASE
ENTRY = B + 0xa71c608
FIRST_FREE = B + 0x85eced4
DIAGNOSTIC = B + 0xa780054
COUNT = B + 0xae14990
LIST_LOCK = B + 0xae14950
COUNT_LOCK = B + 0xae14978
HEAD = B + 0xae14960
ACCOUNTING = B + 0xae14de0
ALLOC_VIEW = B + 0x7f6c230
FREE_VIEW = B + 0x7f6c270
read, value = opening.read, opening.value

SPANS = (
    (0xa71c608, 0xa71c614), (0xa71cf4c, 0xa71cf88), (0xa71cfa4, 0xa71cfb0),
    (0xa71d088, 0xa71d0e0), (0xa71d808, 0xa71d844),
    (0xa782334, 0xa782364), (0xa780864, 0xa78086c), (0xa780a9c, 0xa780ac4),
    (0x85eced0, 0x85ecee0),
)


class Frame(C.Structure):
    _fields_ = [('pc', C.c_uint64), ('sp', C.c_uint64), ('x', C.c_uint64 * 31)]


def bind(lib):
    opening.bind(lib)
    function = lib.apfs_nx_vnode_open_error_result_reference
    function.argtypes = [C.POINTER(Frame), C.c_uint64, opening.READ, opening.WRITE, C.c_void_p]
    function.restype = C.c_int


def after_wrapper(lib, live, profile, actor):
    frame, config, state = decline.prepare(live, profile, actor)
    opening.execute(lib.apfs_nx_vnode_open_reference, opening.PUBLISH, config, state)
    return wrapper_return(frame, config, state)


def wrapper_return(frame, config, state):
    """Restore the APFS caller using the completed wrapper's own stack."""
    original = list(frame['registers'])
    for reg, offset in zip((19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
                           (0x48, 0x40, 0x38, 0x30, 0x28, 0x20, 0x18, 0x10, 0x50, 0x58)):
        original[reg] = value(state, frame['sp'] + offset)
    assert original[30] == frame['return_sentinel'] == ENTRY
    original[0] = config.vn_open_result
    entry = dict(frame, entry=ENTRY, sp=frame['sp'] + 0x60, registers=original,
                 return_sentinel=DIAGNOSTIC)
    return entry, state, config.vn_open_result


def materialize(entry, state):
    blocks = [dict(address=row['address'], data=read(state, row['address'], len(row['data']) // 2).hex())
              for row in entry['blocks']]
    case = dict(entry, blocks=blocks, name='vnode-open-registration-rollback')
    extra = state.keys() - opening.case_memory(case).keys()
    for address in sorted(extra):
        blocks.append(dict(address=address, data=bytes((state[address],)).hex()))
    return case


def bind_free_view(kernel, entry, state):
    """Bind only the typed allocation pair, using the existing APFS free-view checks."""
    from apfs_nx_volume_detach_check import free_view

    case = materialize(entry, state)
    if FREE_VIEW not in state:
        free_view(case, kernel, state, ALLOC_VIEW, FREE_VIEW, 96)
    return opening.case_memory(case)


def model(lib, entry, before, errno):
    state = dict(before)
    x = list(entry['registers'])
    x[0] = errno
    frame = Frame(entry['entry'], entry['sp'], (C.c_uint64 * 31)(*x))
    errors = []

    @opening.READ
    def rd(_context, address, destination, size):
        try:
            C.memmove(destination, read(state, address, size), size)
            return 1
        except KeyError as exc:
            errors.append(('read', hex(address), size, exc))
            return 0

    @opening.WRITE
    def wr(_context, address, source, size):
        try:
            read(state, address, size)
            state.update(enumerate(C.string_at(source, size), address))
            return 1
        except KeyError as exc:
            errors.append(('write', hex(address), size, exc))
            return 0

    thread = entry['architecture']['tpidr_el1']
    status = lib.apfs_nx_vnode_open_error_result_reference(C.byref(frame), thread, rd, wr, None)
    assert status == 1 and not errors, (status, errors)
    assert frame.pc == DIAGNOSTIC and frame.x[27] == errno
    return frame, state, int(frame.x[27])


def images(kernels, live, profiles):
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

    wanted = set()
    for profile in profiles:
        folder = live / 'apfs-nx-volume-close' / profile
        for stage in ('ok-unlinked', 'ok-released'):
            for path in sorted((folder / stage).glob('slice-*/source.json')):
                wanted.update(pc for pc, *_ in json.loads(path.read_text(encoding='utf-8')))
    for first, stop in SPANS:
        wanted.update(range(B + first, B + stop, 4))
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    decoded = {}
    outputs = []
    for kernel in kernels:
        words = {}
        for pc in sorted(wanted):
            raw, section = kernel.word(pc)
            assert raw == kernels[0].word(pc)[0] and section['member'] == kernels[0].section(pc)['member']
            words[pc] = raw
            if pc not in decoded:
                insn = next(decoder.disasm(raw, pc))
                decoded[pc] = (insn.mnemonic, insn.op_str)
        outputs.append((words, decoded))
    return outputs


def verify(lib, kernel, actual, words, live, profile, actor):
    entry, state, errno = after_wrapper(lib, live, profile, actor)
    before = bind_free_view(kernel, entry, state)
    frame, projected, result_errno = model(lib, entry, before, errno)
    target_case = materialize(entry, before)
    used = set()
    trace_count = []
    for image in words:
        run = actual(target_case, *image)
        assert run['status'] == 0 and not run['strict'], (hex(run['stop']), run['strict'])
        assert run['stop'] == DIAGNOSTIC
        observed = run['frame']
        assert (observed['sp'], observed['pc']) == (frame.sp, frame.pc)
        assert observed['x'][19:31] == list(frame.x)[19:31]
        assert observed['x'][0] == frame.x[0]
        trace = run['trace']
        assert trace.index(B + 0xa71c60c) < trace.index(B + 0xa71cf64)
        assert trace.index(B + 0xa71cf64) < trace.index(B + 0xa71d0ac) < trace.index(FIRST_FREE)
        assert trace.index(FIRST_FREE) < trace.index(B + 0xa71d0cc) < trace.index(B + 0xa782334)
        assert trace.index(B + 0xa782334) < trace.index(B + 0xa780864) < trace.index(B + 0xa780aa0)
        assert value(projected, frame.sp + 0xdc, 4) == result_errno == 16
        target = opening.case_memory(run)

        base = entry['sp']
        metadata = [(address, width) for address, width in (
            (COUNT, 4), (HEAD, 8), (ACCOUNTING, 8), (value(before, COUNT_LOCK), 16),
            (value(before, LIST_LOCK), 16), (entry['registers'][25], 96),
            (frame.sp, 32), (frame.sp + 0xd0, 16),
        )]
        freed_node = value(before, HEAD)
        zone = value(before, FREE_VIEW)
        stats = value(before, FREE_VIEW + 8)
        cache = value(before, zone + 0x40)
        magazine = value(before, cache + 16)
        index = value(before, cache + 6, 2)
        metadata.extend(((stats, 16), (cache, 192), (magazine + index * 8, 8)))
        assert value(target, magazine + index * 8) == freed_node
        assert read(target, freed_node, 96) == bytes(96)
        assert value(target, COUNT, 4) == value(before, COUNT, 4) - 1 == 1
        assert value(target, ACCOUNTING) == value(before, ACCOUNTING) - 96
        assert value(target, HEAD) == 0 and value(target, frame.sp + 0xd0) == 0

        for address, width in metadata:
            assert read(projected, address, width) == read(target, address, width), (hex(address), width)
        # Ignore nested helper stack scratch. All declared kernel memory matches,
        # including the temporary allocation slots already freed by the wrapper.
        assert all(target[address] == cell for address, cell in projected.items() if address >= B)
        assert all(address in before for address in range(base + 0x88, base + 0x90))
        used.update(trace)
        trace_count.append(run['instructions'])
    assert trace_count[0] == trace_count[1]
    print(f'{profile}/{actor}: errno={result_errno}, node freed, count=1, '
          f'accounting={value(before, ACCOUNTING)}->{value(projected, ACCOUNTING)}, '
          f'stop={hex(frame.pc)}', flush=True)
    return used, trace_count[0]


def run(args):
    from apfs_nx_spec_check import KC, parent

    kernels = [KC(path) for path in (args.kernel, args.retained)]
    words = images(kernels, args.live, args.samples)
    cases = []
    with TemporaryDirectory(prefix='apfs-nx-vnode-open-error-result-') as tmp:
        shared = Path(tmp) / 'reference.so'
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            str(HERE / 'apfs_nx_vnode_open_reference.c'),
            str(HERE / 'apfs_nx_vnode_open_error_result_reference.c'),
            '-o', str(shared),
        ], check=True)
        lib = C.CDLL(str(shared))
        bind(lib)
        for profile in args.samples:
            for actor in ('target', 'C'):
                cases.append(verify(lib, kernels[0], parent.actual, words, args.live, profile, actor))
    used = set.union(*(pcs for pcs, _ in cases))
    print('PASS_APFS_NX_VNODE_OPEN_ERROR_RESULT_REFERENCE', len(cases), 'cases,',
          len(used), '21G93/21G101 words,', sum(n for _, n in cases), 'instructions per build')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=opening.LIVE)
    parser.add_argument('--kernel', type=Path, default=decline.PRIMARY)
    parser.add_argument('--retained', type=Path, default=decline.RETAINED)
    parser.add_argument('--samples', nargs='+', choices=('vm', '8g'), default=('vm', '8g'))
    run(parser.parse_args())
