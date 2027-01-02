"""Compile the complete target VA-to-PA function and its record continuation."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_sptm_panic'))
from build import build as compile_target

SPANS = ((0x87a74, 0x87b68), (0x60fec, 0x61008))
WALK_SPANS = SPANS + ((0x8c08c, 0x8c1a8), (0x86694, 0x86990))


def ordered_load(i):
    if i.mnemonic == 'ldapr':
        register = i.reg_name(i.operands[0].reg)
        base = i.reg_name(i.operands[1].mem.base)
        assert register.startswith('x') and base.startswith('x')
        assert i.operands[1].mem.disp == 0
        return (f's->x[{int(register[1:])}]=archop(s,{int.from_bytes(i.bytes,"little")}U,'
                f's->x[{int(base[1:])}],8);')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact-root', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--page-walk', action='store_true')
    a = p.parse_args()
    compile_target(a.artifact_root, a.output, spans=WALK_SPANS if a.page_walk else SPANS,
                   translate_extension=ordered_load)
