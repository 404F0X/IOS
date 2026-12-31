"""Advance the APFS mount-open error only after an explicit diagnostic completion.

Prepare the frame and memory with the preceding reference model. The archived
mount entry supplies a component return sentinel, not a native VFS stack.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_nx_vnode_decline_reference_check as decline
import apfs_nx_vnode_open_error_result_reference_check as upstream
import apfs_nx_vnode_open_reference_check as opening


HERE = Path(__file__).resolve().parent
B = opening.BASE
DIAGNOSTIC = upstream.DIAGNOSTIC
DIAGNOSTIC_RETURN = B + 0xa780058
ARGUMENT_RELEASE = B + 0xa780664
TYPED_FREE = B + 0xa78067c
ERRNO_RETURN = B + 0xa780698
FREE_VIEW = B + 0x7f706c0
COMPONENT_RETURN = B + 0xa708eec
read, value = opening.read, opening.value
Frame = upstream.Frame

SPANS = ((0xa780058, 0xa78005c), (0xa780664, 0xa7806bc), (0x85ed578, 0x85ed584))


def bind(lib):
    upstream.bind(lib)
    function = lib.apfs_nx_open_error_caller_reference
    function.argtypes = [C.POINTER(Frame), C.c_uint32, C.c_uint32, opening.READ, opening.WRITE,
                         C.c_void_p]
    function.restype = C.c_int


def bind_arguments_view(kernel, entry, state):
    """Declare the original failure-site variable view; object state stays computed."""
    from apfs_nx_volume_enter_check import variable_view

    case = upstream.materialize(entry, state)
    if FREE_VIEW not in state:
        variable_view(case, kernel, FREE_VIEW)
    return opening.case_memory(case)


def model(lib, projected_frame, projected_state, errno, *, diagnostic_completed=False):
    if not isinstance(diagnostic_completed, bool):
        raise TypeError('diagnostic_completed must be an explicit boolean')
    frame = Frame.from_buffer_copy(projected_frame)
    state = dict(projected_state)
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

    status = lib.apfs_nx_open_error_caller_reference(
        C.byref(frame), errno, diagnostic_completed, rd, wr, None)
    assert status == 1 and not errors, (status, errors)
    return frame, state, int(frame.x[0]) if diagnostic_completed else errno


def images(kernels, live, profiles):
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

    wanted = set()
    for profile in profiles:
        folder = live / 'apfs-nx-volume-unwind' / profile / 'freed'
        for path in sorted(folder.glob('slice-*/source.json')):
            wanted.update(pc for pc, *_ in json.loads(path.read_text(encoding='utf-8')))
    for first, stop in SPANS:
        wanted.update(range(B + first, B + stop, 4))
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    output = []
    for kernel in kernels:
        words, decoded = {}, {}
        for pc in sorted(wanted):
            raw, section = kernel.word(pc)
            expected, expected_section = kernels[0].word(pc)
            assert raw == expected and section['member'] == expected_section['member'], hex(pc)
            words[pc] = raw
            insn = next(decoder.disasm(raw, pc))
            decoded[pc] = (insn.mnemonic, insn.op_str)
        output.append((words, decoded))
    return output


def verify(lib, kernel, actual, instruction_sets, live, profile, actor):
    entry, before_wrapper, errno = upstream.after_wrapper(lib, live, profile, actor)
    bound = upstream.bind_free_view(kernel, entry, before_wrapper)
    pending_frame, pending_state, errno = upstream.model(lib, entry, bound, errno)
    stopped, unchanged, pending_errno = model(lib, pending_frame, pending_state, errno)
    assert bytes(stopped) == bytes(pending_frame) and unchanged == pending_state
    assert stopped.pc == DIAGNOSTIC and pending_errno == errno

    target_entry = dict(entry, entry=DIAGNOSTIC_RETURN, sp=pending_frame.sp,
                        registers=list(pending_frame.x), return_sentinel=COMPONENT_RETURN)
    target_entry['registers'][30] = DIAGNOSTIC_RETURN
    before = bind_arguments_view(kernel, target_entry, pending_state)
    frame, state, result = model(lib, pending_frame, before, errno, diagnostic_completed=True)
    assert frame.pc == COMPONENT_RETURN and frame.x[0] == result == errno == 16
    assert frame.sp == target_entry['sp'] + 0x870

    argument = pending_frame.x[19]
    table = value(before, B + 0x79d3b18)
    metadata = value(before, table + ((argument >> 14) & 0xffffffff) * 16, 2)
    zone = B + 0xab60f40 + (metadata & 0x3ff) * 192
    cpu = value(before, target_entry['architecture']['tpidr_el1'] + 0x1a0)
    assert value(before, cpu, 2) == 0
    size = value(before, zone + 0x34, 2)
    cache = value(before, zone + 0x40)
    magazine = value(before, cache + 16)
    count = value(before, cache + 6, 2)
    heap_stats = value(before, B + 0x7ad5e60)
    assert size == 384 and read(state, argument, size) == bytes(size)
    assert value(state, cache + 6, 2) == count + 1
    assert value(state, magazine + count * 8) == argument
    assert value(state, heap_stats + 8) == value(before, heap_stats + 8) + size
    accounting = value(before, upstream.ACCOUNTING)
    assert value(state, upstream.ACCOUNTING) == accounting - 0x144

    target_case = upstream.materialize(target_entry, before)
    used = set()
    instructions = []
    for image in instruction_sets:
        run = actual(target_case, *image)
        assert run['status'] == 0 and not run['strict'], (hex(run['stop']), run['strict'])
        assert run['stop'] == COMPONENT_RETURN
        observed = run['frame']
        assert (observed['sp'], observed['pc'], observed['x'][0]) == (frame.sp, frame.pc, frame.x[0])
        assert observed['x'][19:31] == list(frame.x)[19:31]
        trace = run['trace']
        assert DIAGNOSTIC not in trace
        assert trace.index(ARGUMENT_RELEASE) < trace.index(TYPED_FREE) < trace.index(ERRNO_RETURN)
        expected = opening.case_memory(run)
        assert all(expected[address] == byte for address, byte in state.items() if address >= B)
        used.update(trace)
        instructions.append(run['instructions'])
    assert instructions[0] == instructions[1]
    print(f'{profile}/{actor}: pending {hex(DIAGNOSTIC)}, return {result} at {hex(frame.pc)}, '
          f'freed {size} bytes, accounting {accounting}->{accounting - 0x144}', flush=True)
    return used, instructions[0]


def run(args):
    from apfs_nx_spec_check import KC, parent

    kernels = [KC(path) for path in (args.kernel, args.retained)]
    words = images(kernels, args.live, args.samples)
    cases = []
    with TemporaryDirectory(prefix='apfs-nx-open-error-caller-reference-') as tmp:
        shared = Path(tmp) / 'reference.so'
        sources = ('apfs_nx_vnode_open_reference.c', 'apfs_nx_vnode_open_error_result_reference.c',
                   'apfs_nx_open_error_caller_reference.c')
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            *(str(HERE / path) for path in sources), '-o', str(shared),
        ], check=True)
        lib = C.CDLL(str(shared))
        bind(lib)
        for profile in args.samples:
            for actor in ('target', 'C'):
                cases.append(verify(lib, kernels[0], parent.actual, words, args.live, profile, actor))
    used = set.union(*(pcs for pcs, _ in cases))
    print('PASS_APFS_NX_OPEN_ERROR_CALLER_REFERENCE', len(cases), 'cases,',
          len(used), '21G93/21G101 words,', sum(count for _, count in cases), 'instructions per build')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=opening.LIVE)
    parser.add_argument('--kernel', type=Path, default=decline.PRIMARY)
    parser.add_argument('--retained', type=Path, default=decline.RETAINED)
    parser.add_argument('--samples', nargs='+', choices=('vm', '8g'), default=('vm', '8g'))
    run(parser.parse_args())
