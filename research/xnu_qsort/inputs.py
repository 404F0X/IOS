"""Bounded external-image reader and explicit output directory."""
from pathlib import Path
import argparse,resource,sys
R=Path(__file__).resolve().parent
parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',required=True,type=Path)
parser.add_argument('--run-root',required=True,type=Path)
args=parser.parse_args();P=args.artifact_root.resolve();OUT=args.run_root.resolve()
OUT.mkdir(parents=True,exist_ok=True)
resource.setrlimit(resource.RLIMIT_CPU,(60,60));resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,)*2)
resource.setrlimit(resource.RLIMIT_FSIZE,(64*1024**2,)*2)
sys.path.insert(0,str(R.parent/'xnu_bootstrap'))
# Existing segment-aware parser. Prevent its argparse from seeing our output
# argument, without changing the supplied artifact root.
argv=sys.argv;sys.argv=[argv[0],'--artifact-root',str(P)]
try:
 import discover as image
finally:sys.argv=argv
F=image.F;B=image.B;raw=image.raw;bounds=image.bounds;read=image.read
