"""Reuse explicit artifact/output arguments and the real SPTM Mach-O reader."""
from pathlib import Path
import importlib.util
import argparse
import sys

R = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--dt-file', type=Path)
parser.add_argument('--argument-root', type=Path, default=R.parents[1] / 'runs/sptm-boot-args')
options, remaining = parser.parse_known_args()
DT_FILE = options.dt_file.resolve() if options.dt_file else None
ARGUMENT_ROOT = options.argument_root.resolve()
spec = importlib.util.spec_from_file_location('boot_dt_image_inputs', R.parent / 'sptm_boot_args/inputs.py')
source = importlib.util.module_from_spec(spec)
original_argv = sys.argv
sys.argv = [sys.argv[0], *remaining]
try:
    spec.loader.exec_module(source)
finally:
    sys.argv = original_argv
P, OUT, B = source.P, source.OUT, source.B
read, raw, segments, cstring = source.read, source.raw, source.segments, source.cstring
