"""New VBAR producer and real lower-A64 SVC vector/prefix: 22 target words."""
import argparse
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'txm_sptm_panic'))
from panic_target import B

spec = importlib.util.spec_from_file_location('exception_target_compiler', HERE.parent / 'txm_sptm_panic/build.py')
compiler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compiler)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    compiler.build(args.artifact_root, args.output, spans=(
        (0x6b8bc, 0x6b8c8), (0x64400, 0x64404), (0x61904, 0x6194c)))
