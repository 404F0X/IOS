"""APFS source inode name fields and the actual resource-fork snprintf ABI."""
from pathlib import Path
import argparse
import ctypes as C
import struct
import subprocess

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import apfs_vnode_prepare_check as prepare
from apfs_vnode_prepare_check import (
    B, KC, U, Bus, Invoke, Result, WSP, FP, SCRATCH, SOURCE, INODE, THREAD,
    ctor, prior, compressed, load, save, put, memory,
)

HERE = Path(__file__).resolve().parent
SELECT, WRITEBACK = B + 0xa70938c, B + 0xa709414
TABLE, DATA = B + 0x17b70000, B + 0x17b71000
DEFAULT = B + 0x797234a
OUTPUT = Path('../../sptm-boot-region-transition-live/apfs-name-select')
KERNEL = Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload')


def build(out):
    libpath = out / 'prepare.so'
    sources = ['apfs_vnode_prepare.c', 'ubc_setsize.c', 'object_lock.c', '../typed_heap/iomalloc_allocator.c']
    subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-shared', '-fPIC', *[str(HERE / f) for f in sources],
                    '-o', str(libpath)], check=True)
    lib = C.CDLL(str(libpath.resolve()))
    lib.apfs_vnode_prepare_reference.argtypes = [
        C.POINTER(Bus), U, C.POINTER(U), U, U, C.c_uint, Invoke, C.c_void_p, C.POINTER(Result)]
    return lib


def source(k, out, spans):
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    words, decoded = {}, {}
    for start, end in spans:
        for pc in range(B + start, B + end, 4):
            word = k.word(pc)[0]
            instruction = next(decoder.disasm(word, pc))
            words[pc] = word
            decoded[pc] = instruction.mnemonic, instruction.op_str
    save(out / 'source.json', [[pc, word.hex(), *decoded[pc]] for pc, word in words.items()])
    return words, decoded


def cases():
    utf8 = '笔记.txt'.encode() + b'\0'
    for name, fields, expected in [
        ('no-fields', [], DEFAULT),
        ('unrelated-only', [(1, b'abcd')], DEFAULT),
        ('first-name-empty', [(4, b'\0'), (4, utf8)], DEFAULT),
        ('first-name', [(4, b'plain\0')], DATA),
        ('aligned-utf8', [(1, b'abc'), (2, b'123456789'), (4, utf8)], DATA + 24),
    ]:
        x = [0] * 31
        x[25], x[26], x[28], x[29], x[30] = INODE, WSP + 0xf0, ctor.NODE, FP, ctor.END
        c = dict(name=name, entry=SELECT, sp=WSP, registers=x, profile=1,
                 initial_q=(b'\xcc' * 512).hex(), initial_nzcv=0x20000000,
                 architecture={'tpidr_el1': THREAD}, blocks=[], native_metadata=False,
                 provenance='Interior software ABI after metadata selection. Explicit inode fields and scratch storage.')
        ctor.add(c, ctor.STACK, 0x4000, 0xcc)
        ctor.add(c, INODE, 0x1a8)
        ctor.add(c, SCRATCH, 0x400, 0xcc)
        put(c, WSP + 0x78, SCRATCH)
        put(c, WSP + 0x58, SOURCE)
        put(c, INODE + 0x148, len(fields), 2)
        if fields:
            descriptors = b''.join(struct.pack('<BBH', kind, 0, len(data)) for kind, data in fields)
            payload = b''.join(data + bytes(-len(data) % 8) for _, data in fields)
            c['blocks'].extend([dict(address=TABLE, data=descriptors.hex()),
                                dict(address=DATA, data=payload.hex())])
            put(c, INODE + 0x150, TABLE)
            put(c, INODE + 0x158, DATA)
        yield c, expected


def value(cells, address, size=8):
    return int.from_bytes(bytes(cells[address + i] for i in range(size)), 'little')


def compare_memory(t, g, private=None, *, stack_pcs=(), retired_lr=None, dead_bytes=()):
    def visible(a):
        if retired_lr is not None and retired_lr <= a < retired_lr+8:
            return False
        return not private or not private[0] <= a < private[1]

    def beats(rows):
        for op, pc, a, size, data in rows:
            for offset in range(0, size, 8):
                if visible(a + offset) or pc in stack_pcs:
                    yield [op, pc, a + offset, min(8, size - offset), data[2 * offset:2 * offset + 16]]

    left, right = list(beats(t['accesses'])), list(beats(g['accesses']))
    assert left == right, next((pair for pair in zip(left, right) if pair[0] != pair[1]), (len(left), len(right)))
    cells, other = memory(t['blocks']), memory(g['blocks'])
    assert cells.keys() == other.keys()
    assert all(cells[a] == other[a] for a in cells if visible(a) and a not in dead_bytes)
    assert t['strict'] == g['strict'] and t['status'] == g['status']
    assert not t['Device'] and not g['Device']
    assert g['architecture_events'] == [{k:v for k,v in event.items() if k != 'known'}
                                       for event in t['architecture_events']]
    return cells, len(left)


def compare(t, g, private=None, **kwargs):
    cells, count = compare_memory(t, g, private, **kwargs)
    assert t['status'] == 4
    original, call = t['pending'][-1], g['result']['pending']
    for key in ('pc', 'target', 'return_pc'):
        assert original[key] == call[key]
    for i, arg in enumerate(call['arguments']):
        if call['defined_argument_mask'] & (1 << i):
            assert arg == original['arguments'][i]
    return cells, count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, default=KERNEL)
    parser.add_argument('--output', type=Path, default=OUTPUT)
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    words, decoded = source(KC(args.kernel), out, [(0xa70938c, 0xa709414), (0xa70979c, 0xa7097a8)])
    lib = build(out)
    rows = []
    for c, expected in cases():
        folder = out / c['name']
        folder.mkdir(exist_ok=True)
        compressed(folder / 'input.json.gz', c)
        t = prior.raw(c, words, decoded)
        compressed(folder / 'target.json.gz', t)
        g = prepare.reference(lib, c)
        compressed(folder / 'C.json.gz', g)
        cells, accesses = compare(t, g)
        assert t['frame']['x'][:3] == [SCRATCH, 0x400, B + 0x797235a]
        assert t['stop'] == B + 0x8497994 and t['frame']['x'][24] == SCRATCH
        assert value(cells, WSP) == expected and value(cells, WSP + 8) == B + 0x79716f9
        assert value(cells, FP - 0xac, 4) == 0x8400
        rows.append(dict(name=c['name'], words=t['instructions'], accesses=accesses, selected=hex(expected)))
    result = dict(status='PASS_APFS_INODE_NAME_SELECTION', rows=rows, native_metadata=False)
    save(out / 'checks.json', result)
    print(result)


if __name__ == '__main__':
    main()
