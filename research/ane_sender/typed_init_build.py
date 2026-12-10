"""Complete target functions for typed STARTUP and its first name allocation."""
import argparse
from pathlib import Path
from initializer_registry_topology_build import build, B

ENTRIES = (0x872D778, 0x872F704, 0x872F144, 0x872F300, 0x872EE28,
           0x872D97C, 0x8497B1C, 0x84979F8, 0x8030634, 0x807CEA8)

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):
        p.add_argument('--'+n,type=Path,required=True)
    args=vars(p.parse_args())
    build(**args,entries=[B+n for n in ENTRIES])
