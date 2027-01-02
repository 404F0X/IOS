"""Build the actual restore boot-argument predicate and ctype dependency."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_context'))
from build import build
from discover import B


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build(args.payload, args.artifact_root, args.output,
          spans=((B + 0x18470, B + 0x1862c), (B + 0x23b18, B + 0x23b30)))
