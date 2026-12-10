"""New real zone_init call block and permanent-zone setup callback only."""
from initializer_registry_build import build
if __name__=='__main__':
    import argparse
    from pathlib import Path
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','base-directory','discovery','output'):
        p.add_argument('--'+n,required=True,type=Path)
    build(**vars(p.parse_args()))
