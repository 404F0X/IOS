"""Check the vnode_open wrapper after a separately supplied vn_open EBUSY.

Reuse the recorded software frame immediately before vn_open and enter only the
wrapper's continuation. Rebind the saved typed-free words to both kernel images.
The supplied errno does not come from a spec_open or d_open result.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_nx_vnode_open_reference_check as opening


HERE = Path(__file__).resolve().parent
ARTIFACTS = HERE.parents[2] / 'recovered-artifacts'
PRIMARY = ARTIFACTS / 'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'
RETAINED = ARTIFACTS / 'vm-vfs-upl/evidence/target/kernelcache.macho'
B = opening.BASE
INNER_ENTRY = B + 0x81cb5ac
CONTINUATION = B + 0x81a96ec
ATTRIBUTE_FREE_CALL = B + 0x81a96fc
SUCCESS_VNODE_READ = B + 0x81a9708
CLEAR_OUTPUT = B + 0x81a970c
NAMEIDATA_FREE_CALL = B + 0x81a971c
RETURN = B + 0x81a973c
EBUSY = 16
ATTRIBUTE_VIEW = B + 0x7ad97e0
NAMEIDATA_VIEW = B + 0x7ad8d20


def lookup_input(live, profile, actor):
    """Inner entry before lookup. Neither driver nor vn_open has returned."""
    entry = opening.load(live / 'apfs-nx-volume-register' / profile / f'{actor}.json.gz')
    regs = entry['registers']
    assert entry['entry'] == INNER_ENTRY and regs[30] == CONTINUATION
    before = opening.case_memory(entry)
    nameidata, fmode_slot, attributes = regs[:3]
    vnode = int(entry['volume_input']['device_vnode'], 16)
    assert nameidata == regs[20] and attributes == regs[22]
    assert opening.value(before, nameidata + 0x28) == 0
    inputs = opening.OpenInput(
        vnode, entry['architecture']['tpidr_el1'], nameidata, attributes, regs[19],
        opening.value(before, fmode_slot, 4), -1, -1,
    )
    return entry, inputs, before


def continuation(entry, before, errno):
    end = opening.value(before, entry['sp'] + 0x58)
    return dict(entry, entry=CONTINUATION, registers=[errno, *entry['registers'][1:]], return_sentinel=end)


def prepare(live, profile, actor):
    entry, inputs, before = lookup_input(live, profile, actor)
    inputs.vn_open_result = EBUSY
    return continuation(entry, before, EBUSY), inputs, before


def code(kernels, source_paths):
    saved = {}
    for path in source_paths:
        for pc, raw, op, operands in json.loads(path.read_text(encoding='utf-8')):
            row = (bytes.fromhex(raw), (op, operands))
            assert pc not in saved or row == saved[pc]
            saved[pc] = row

    # Both branches lie in the wrapper. The success-only load is checked even
    # though the error control must omit it from its trace.
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for pc in range(CONTINUATION, RETURN + 4, 4):
        raw, _ = kernels[0].word(pc)
        insn = next(decoder.disasm(raw, pc))
        row = (raw, (insn.mnemonic, insn.op_str))
        assert pc not in saved or row == saved[pc]
        saved[pc] = row

    images = []
    for kernel in kernels:
        words = {}
        for pc, (raw, _) in saved.items():
            word, section = kernel.word(pc)
            assert word == raw and section['member'] == kernels[0].section(pc)['member'], hex(pc)
            words[pc] = word
        images.append((words, {pc: decoded for pc, (_, decoded) in saved.items()}))
    return images


def ownership(state, config):
    value = opening.value
    cpu = value(state, config.thread + 0x1a0)
    cpu_offset = value(state, cpu, 2) << 14
    for view, element in ((ATTRIBUTE_VIEW, config.attributes), (NAMEIDATA_VIEW, config.nameidata)):
        zone = value(state, view)
        size = value(state, zone + 0x34, 2)
        stats = value(state, view + 8) + cpu_offset + 8
        cache = value(state, zone + 0x40) + cpu_offset
        count = value(state, cache + 6, 2)
        magazine = value(state, cache + 0x10)
        yield element, size, stats, cache + 6, magazine + count * 8


def order(accesses, config, placements):
    """Require both typed frees to straddle the single write of the null result."""
    output_writes = [index for index, (kind, address, _, _) in enumerate(accesses)
                     if kind == 'w' and address == config.output_slot]
    assert len(output_writes) == 1
    output = output_writes[0]
    assert accesses[output] == ('w', config.output_slot, 8, bytes(8))
    for phase, (element, size, stats, count, cell) in enumerate(placements):
        relevant = [index for index, (kind, addr, _, _) in enumerate(accesses)
                    if kind == 'w' and (element <= addr < element + size or addr in (stats, count, cell))]
        assert relevant
        assert all((index > output) == bool(phase) for index in relevant)


def compare_case(lib, actual, images, live, profile, actor):
    frame, config, before = prepare(live, profile, actor)
    state = dict(before)
    placements = list(ownership(before, config))
    accesses = opening.execute(lib.apfs_nx_vnode_open_reference, opening.PUBLISH, config, state)
    order(accesses, config, placements)
    assert all(not (kind == 'r' and address == config.nameidata + 0x28)
               for kind, address, _, _ in accesses)

    read = opening.read
    value = opening.value
    assert value(state, config.output_slot) == 0
    cleared = [(element, size) for element, size, _, _, _ in placements]
    spec = value(before, config.vnode + 0x78)
    unaffected = [(config.vnode, 0x100), (spec, 0x1c), (config.thread + 0x1a8, 4)]
    regions = [(config.output_slot, 8), *unaffected]
    for region in unaffected:
        assert read(state, *region) == read(before, *region)
    for element, size, stats, count, cell in placements:
        assert read(state, element, size) == bytes(size)
        assert value(state, stats) == value(before, stats) + size
        assert value(state, count, 2) == value(before, count, 2) + 1
        assert value(state, cell) == element
        regions.extend(((stats, 8), (count, 2), (cell, 8)))

    observations = []
    for words, decoded in images:
        target = actual(frame, words, decoded)
        assert target['status'] == 0 and not target['strict']
        assert target['stop'] == frame['return_sentinel']
        trace = target['trace']
        assert trace.index(ATTRIBUTE_FREE_CALL) < trace.index(CLEAR_OUTPUT) < trace.index(NAMEIDATA_FREE_CALL)
        assert SUCCESS_VNODE_READ not in trace
        target_accesses = [(kind, address, size, bytes.fromhex(data))
                           for kind, _, address, size, data in target['accesses']]
        order(target_accesses, config, placements)
        expected_callee_saved = [
            value(before, frame['sp'] + offset)
            for offset in (0x48, 0x40, 0x38, 0x30, 0x28, 0x20, 0x18, 0x10, 0x50, 0x58)
        ]
        result = target['frame']
        assert result['x'][19:23] + result['x'][23:27] + result['x'][29:31] == expected_callee_saved
        assert result['x'][27:29] == frame['registers'][27:29]
        assert result['sp'] == frame['sp'] + 0x60
        beats = opening.compare('vnode_open_decline', accesses, [target], state, regions,
                                config.output_slot, cleared, expected_x0=EBUSY)
        observations.append((target['instructions'], beats))
    assert observations[0] == observations[1]
    print(f'{profile}/{actor}: returned {EBUSY}, cleared vpp, freed {cleared[0][1]}/{cleared[1][1]} '
          f'bytes, {observations[0][1]} ordered accesses', flush=True)
    return observations[0]


def run(args):
    from apfs_nx_spec_check import KC, parent

    kernels = [KC(path) for path in (args.kernel, args.retained)]
    paths = [args.live / 'apfs-nx-volume-lookup' / profile / 'opened' / 'slice-00' / 'source.json'
             for profile in args.samples]
    images = code(kernels, paths)
    with TemporaryDirectory(prefix='apfs-nx-vnode-decline-reference-') as tmp:
        library = Path(tmp) / 'reference.so'
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            str(HERE / 'apfs_nx_vnode_open_reference.c'), '-o', str(library),
        ], check=True)
        lib = C.CDLL(str(library))
        opening.bind(lib)
        samples = [compare_case(lib, parent.actual, images, args.live, profile, actor)
                   for profile in args.samples for actor in ('target', 'C')]
    print('PASS_APFS_NX_VNODE_DECLINE_REFERENCE', len(samples), 'cases,',
          len(images[0][0]), '21G93/21G101 words,',
          sum(steps for steps, _ in samples), 'instructions per build', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=opening.LIVE)
    parser.add_argument('--kernel', type=Path, default=PRIMARY)
    parser.add_argument('--retained', type=Path, default=RETAINED)
    parser.add_argument('--samples', nargs='+', choices=('vm', '8g'), default=('vm', '8g'))
    run(parser.parse_args())
