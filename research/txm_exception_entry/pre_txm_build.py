"""Reuse the actual pre-TXM environment saver, stopping before ERET."""
import argparse
from pathlib import Path
from build import compiler

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    compiler.build(args.artifact_root, args.output, spans=((0x60ab8, 0x60b60),))
