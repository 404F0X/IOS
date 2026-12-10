"""Append only original driver mode initialization and missing surface load."""
import argparse
from pathlib import Path
import build_afpp as private

WINDOWS=((0xFFFFFE0008EB1348,0xFFFFFE0008EB1350),
         (0xFFFFFE0008EB13EC,0xFFFFFE0008EB13F0),
         (0xFFFFFE0008EB1880,0xFFFFFE0008EB1884),
         (0xFFFFFE0008F05C7C,0xFFFFFE0008F05C80))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','base-directory','output'):p.add_argument('--'+n,required=True,type=Path)
    private.AP_WINDOWS=WINDOWS
    private.FW_WINDOWS=()
    private.build(**vars(p.parse_args()))
