"""Append the complete AP initializer and its real caller argument prefix.

PACIBSP/RETAB retain the existing exact-word architecture callback.  This
module supplies neither an AP key nor a replacement signed return address.
"""
import argparse
from pathlib import Path
import build_afpp as private

INITIALIZER=0xFFFFFE0008EB1308
CALLER=0xFFFFFE0008EB30A4
CALL_BLOCK=0xFFFFFE0008EB3160
WINDOWS=((INITIALIZER,0xFFFFFE0008EB18F0),
         (CALLER,0xFFFFFE0008EB3170))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','base-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    private.AP_WINDOWS=WINDOWS
    private.FW_WINDOWS=()
    private.build(**vars(p.parse_args()))
