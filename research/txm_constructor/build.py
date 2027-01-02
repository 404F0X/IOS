"""Lift the TXM constructor and its DeviceTree/string dependencies."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_context'))
from build import build as build_context
from discover import B

ENTRY, END = B + 0x1b214, B + 0x1b4d0
SPANS = (
    (ENTRY, END),
    (B + 0x20e64, B + 0x21254),  # model and the three /chosen flags
    (B + 0x41834, B + 0x41e04),  # bounded DT lookup, property, traversal
    (B + 0x23710, B + 0x237f8),  # strcmp
    (B + 0x23810, B + 0x23930),  # strncmp
    (B + 0x23a00, B + 0x23a60),  # vector strlen
    (B + 0x23a80, B + 0x23af4),  # strstr
    (B + 0x24ca0, B + 0x24ca8),
    (B + 0x24ddc, B + 0x24de4),
    (B + 0x24e88, B + 0x24e90),
    (B + 0x1ccf8, B + 0x1cd24),  # actual logging varargs wrapper
    (B + 0x20d74, B + 0x20e30),  # DT context publisher, then tail-call logging
    (B + 0x417e0, B + 0x41834),  # bounded context {base,size} initialization
    (B + 0x18438, B + 0x18470),  # bootargs pointer publisher
)


def vector_operations(source):
    prefix = '''if i.mnemonic in ('orr','eor','and','cmeq','cmhi') and i.op_str.startswith('v'):
                    assert i.op_str.count('.16b')==3
                    dst,left,right=[int(i.reg_name(o.reg)[1:]) for o in i.operands]
                    lhs,rhs=f's->q[{left}][j]',f's->q[{right}][j]'
                    expressions={'orr':f'{lhs}|{rhs}','eor':f'{lhs}^{rhs}','and':f'{lhs}&{rhs}','cmeq':f'({lhs}=={rhs})?255:0','cmhi':f'({lhs}>{rhs})?255:0'}
                    code=f'for(unsigned j=0;j<16;j++)s->q[{dst}][j]=(uint8_t)({expressions[i.mnemonic]});'
                elif i.mnemonic=='uminv':
                    assert i.reg_name(i.operands[0].reg).startswith('b') and '.16b' in i.op_str
                    dst=int(i.reg_name(i.operands[0].reg)[1:]);src=int(i.reg_name(i.operands[1].reg)[1:])
                    code=f'{{uint8_t minimum=255;for(unsigned j=0;j<16;j++)if(s->q[{src}][j]<minimum)minimum=s->q[{src}][j];memset(s->q[{dst}],0,16);s->q[{dst}][0]=minimum;}}'
                elif i.mnemonic=='fmov' and i.op_str.startswith('w'):
                    assert i.reg_name(i.operands[1].reg).startswith('s')
                    src=int(i.reg_name(i.operands[1].reg)[1:])
                    code=f'{{uint32_t bits;memcpy(&bits,s->q[{src}],4);'+ns['target'](i.reg_name(i.operands[0].reg),'bits')+'}'
                elif i.mnemonic=='dup' '''
    assert "if i.mnemonic=='dup' " in source
    return source.replace("if i.mnemonic=='dup' ", prefix, 1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build_context(args.payload, args.artifact_root, args.output,
                  spans=SPANS, translation_extension=vector_operations)
