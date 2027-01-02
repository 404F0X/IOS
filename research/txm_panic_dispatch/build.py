"""Compile the complete panic-record/owner selection path through dispatch."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_sptm_panic'))
from build import build as compile_target


def extension(i):
    word = int.from_bytes(i.bytes, 'little')
    if i.address & 0xfffff == 0x6101c:
        assert i.mnemonic == 'mov' and i.op_str == 'sp, x9'
        return f's->sp=archop(s,{word}U,s->x[9],0);'
    if i.address & 0xfffff == 0x61058:
        assert i.mnemonic == 'stp' and i.op_str == 'x29, x30, [sp, #-0x10]!'
        return (f'a=s->sp-16;store(s,a,s->x[29],8);store(s,a+8,s->x[30],8);'
                f's->sp=archop(s,{word}U,a,0);')
    if i.mnemonic == 'cash':
        assert i.op_str == 'w8, w9, [x10]'
        return (f's->x[8]=archop(s,{word}U,(uint32_t)s->x[8]|'
                '((uint64_t)(uint32_t)s->x[9]<<32),s->x[10]);')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact-root', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    compile_target(a.artifact_root, a.output, spans=((0x61008, 0x610c0),),
                   translate_extension=extension)
