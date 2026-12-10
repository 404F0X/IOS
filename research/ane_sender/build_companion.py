"""Append the actual controller companion allocation/publication producer."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import build as builder

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','artifact-root','base-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    a=p.parse_args()
    builder.WINDOWS=((0x3D3A4,0x3D3D0),(0x3CD68,0x3CD6C),
                     (0x407C8,0x40800),(0x416B8,0x416C8),
                     (0x41E7C,0x41EA8))
    builder.build(a.payload,a.artifact_root,a.base_directory,a.output)
