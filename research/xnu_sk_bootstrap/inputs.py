"""Explicit external inputs for the bounded SPTM argument consumer increment."""
from pathlib import Path
import argparse,resource,sys
R=Path(__file__).resolve().parent
parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',required=True,type=Path)
parser.add_argument('--run-root',required=True,type=Path)
for name in ('qsort','trace','initializer','bootargs','dt-tunable','startup-next','percpu','stack-init','panic-init','tunable-tail'):
 parser.add_argument('--'+name+'-root',type=Path,default=R.parents[1]/('runs/xnu-'+name))
args=parser.parse_args();P=args.artifact_root.resolve();OUT=args.run_root.resolve()
QSORT=args.qsort_root.resolve();TRACE=args.trace_root.resolve();INITIALIZER=args.initializer_root.resolve()
BOOTARGS=args.bootargs_root.resolve();DT=args.dt_tunable_root.resolve();NEXT=args.startup_next_root.resolve();PERCPU=args.percpu_root.resolve();STACK=args.stack_init_root.resolve();PANIC=args.panic_init_root.resolve();TAIL=args.tunable_tail_root.resolve()
OUT.mkdir(parents=True,exist_ok=True)
resource.setrlimit(resource.RLIMIT_CPU,(60,60));resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,)*2)
resource.setrlimit(resource.RLIMIT_FSIZE,(64*1024**2,)*2)
sys.path.insert(0,str(R.parent/'xnu_bootstrap'))
argv=sys.argv;sys.argv=[argv[0],'--artifact-root',str(P)]
try:import discover as image
finally:sys.argv=argv
F=image.F;B=image.B;raw=image.raw;bounds=image.bounds;read=image.read
