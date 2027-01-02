"""Append derived ANE manager field publishers used by the command continuation."""
import argparse
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane_worker'))
import build as builder

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('payload','artifact-root','base-directory','output'):
        p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args()
    builder.WINDOWS=((0x144A4,0x144B4),(0x14594,0x145A0),
                     (0x14744,0x14758),(0x14768,0x14778),
                     (0x8ACC,0x8AF0),(0x276E0,0x27C54),
                     (0x93BEC,0x93C8C),(0x8BC4,0x8C50),(0x8CE8,0x8D8C),
                     (0xA2AF4,0xA2B44),(0xA549C,0xA54A4),
                     (0x976B8,0x976F8),(0x97A18,0x97B04),
                     (0x27D88,0x27E68),(0x97784,0x9783C),(0x97954,0x97A18),
                     (0xA55D8,0xA55E8),(0xA5754,0xA5764),
                     (0xA28EC,0xA2AF4),(0x9F4A0,0x9F4E8),(0xA50AC,0xA50BC),
                     (0xA5070,0xA5084))
    builder.build(a.payload,a.artifact_root,a.base_directory,a.output)
