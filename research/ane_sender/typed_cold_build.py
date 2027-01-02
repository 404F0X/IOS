"""Complete target functions used by the fresh pre-expansion AP component."""
import argparse
from pathlib import Path
from initializer_registry_topology_build import build

B = 0xfffffe0000000000
ENTRIES = [B+x for x in (0x814f730, 0x7fc5a44, 0x8702e2c,
                         0x8730ce8, 0x87320c0, 0x8731ac0, 0x872d778)]

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'artifact-root', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args()
    build(a.kernel, a.artifact_root, a.output, ENTRIES)
