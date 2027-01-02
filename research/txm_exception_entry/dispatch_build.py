"""Build only the newly resumed FE selector through the first environment read."""
import argparse
from pathlib import Path
from build import compiler

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    compiler.build(args.artifact_root, args.output, spans=((0x619a4, 0x619d0),))
