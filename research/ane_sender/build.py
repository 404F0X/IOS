"""Add the real derived-manager mutex resource acquisition/publication block."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane_worker'))
import build as builder

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('payload', 'artifact-root', 'base-directory', 'output'):
        parser.add_argument('--'+name, required=True, type=Path)
    args = parser.parse_args()
    builder.WINDOWS = ((0x14508, 0x14524), (0x34A70, 0x34A98))
    builder.build(args.payload, args.artifact_root, args.base_directory, args.output)
