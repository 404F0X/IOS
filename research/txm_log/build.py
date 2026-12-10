"""Build actual TXM logger and formatter words; retain explicit atomic order."""
import argparse
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'txm_context'))
from build import build as compile_spans
from discover import B

spec = importlib.util.spec_from_file_location('txm_constructor_build', HERE.parent / 'txm_constructor/build.py')
constructor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(constructor)

SPANS = (
    (B + 0x1cd24, B + 0x1ce98),
    (B + 0x23b30, B + 0x24060),
    (B + 0x241cc, B + 0x248e0),
    (B + 0x23960, B + 0x23a00),
    (B + 0x24dec, B + 0x24df4),
    (B + 0x24e90, B + 0x24e98),
    (B + 0x22fd0, B + 0x23118),
    (B + 0x207e8, B + 0x207f0),  # real DT-return -> bootargs-publisher call
    (B + 0x24b70, B + 0x24b78),  # actual copy veneer
    (B + 0x23430, B + 0x236fc),  # complete overlap-aware copy
    (B + 0x24bdc, B + 0x24be4),  # actual fill veneer, shares memset body
)


def extend(source):
    source = constructor.vector_operations(source)
    prefix = '''if i.mnemonic=='sxtb':
                    value=ns['val'](i,i.operands[1]);code=ns['target'](i.reg_name(i.operands[0].reg),f'(({value}&127)-({value}&128))')
                elif i.mnemonic=='dup' and '.2d' in i.op_str:
                    dst=int(i.reg_name(i.operands[0].reg)[1:]);value=ns['val'](i,i.operands[1])
                    code=f'{{uint64_t lane={value};memcpy(s->q[{dst}],&lane,8);memcpy(s->q[{dst}]+8,&lane,8);}}'
                elif i.mnemonic in ('ldadd','ldaddl'):
                    assert i.address in (B+0x1cd64,B+0x1cdf8) and i.op_str.startswith('w'), (hex(i.address),i.mnemonic,i.op_str,hex(B))
                    code='a='+ns['addr'](i,i.operands[2])+';b='+ns['val'](i,i.operands[0])+';'+ns['target'](i.reg_name(i.operands[1].reg),f'archop(s,{int.from_bytes(i.bytes,"little")}U,a,b)')
                elif i.mnemonic in ('orr','''
    assert "if i.mnemonic in ('orr'," in source
    return source.replace("if i.mnemonic in ('orr',", prefix, 1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    compile_spans(args.payload, args.artifact_root, args.output,
                  spans=SPANS, translation_extension=extend)
