"""Actual TXM chain rebase/signer plus the error callback logger wrapper."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_context'))
from build import build
from discover import B


def pacia1716(source):
    old = "code = ns['translate'](i)"
    assert source.count(old) == 1
    return source.replace(old, "code = (f's->x[17]=archop(s,{int.from_bytes(i.bytes,\"little\")}U,s->x[17],s->x[16]);' if i.mnemonic=='pacia1716' else f'archop(s,{int.from_bytes(i.bytes,\"little\")}U,s->x[0],s->x[16]);stop(s,11,s->pc);' if i.mnemonic=='svc' else ns['translate'](i))")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--panic', action='store_true', help='include the fatal path through the SVC boundary')
    args = parser.parse_args()
    spans = ((B + 0x54000, B + 0x540e8), (B + 0x20728, B + 0x20758))
    if args.panic:
        spans += ((B + 0x20bdc, B + 0x20c44), (B + 0x22fa4, B + 0x22fbc),
                  (B + 0x209b4, B + 0x209d4), (B + 0x20a74, B + 0x20b70),
                  (B + 0x20d34, B + 0x20d74), (B + 0x425a4, B + 0x425b8),
                  (B + 0x58058, B + 0x58064))
    build(args.payload, args.artifact_root, args.output,
          spans=spans, translation_extension=pacia1716)
