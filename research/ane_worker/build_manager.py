"""Append manager startup/consumer functions to the accepted owner map."""
import argparse
from pathlib import Path
import build as builder
from manager_windows import WINDOWS

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('payload','artifact-root','base-directory','output'):
        p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args()
    builder.WINDOWS=WINDOWS
    builder.build(a.payload,a.artifact_root,a.base_directory,a.output)
