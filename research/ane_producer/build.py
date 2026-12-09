"""Reuse the existing ANE/R77 builder for the one new state-writer window."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
import build_handler

ENTRY, END = 0x1A554, 0x1A60C


def build(payload, artifact_root, output):
    build_handler.ENTRY, build_handler.END = ENTRY, END
    build_handler.build(payload, artifact_root, output)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    build(a.payload, a.artifact_root, a.output)
