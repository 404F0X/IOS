"""Continue the same source-backed startup state with the next callback."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('startup_next_DT',R.parent/'xnu_dt_tunable/adapter.py')
dt=importlib.util.module_from_spec(spec);spec.loader.exec_module(dt)
def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,trace_root,initializer_root,bootargs_root,dt_root,run_root,entry=None,extra_maps=()):
 return dt.run(bus,arch,frame,return_pc,artifact_root=artifact_root,qsort_root=qsort_root,trace_root=trace_root,initializer_root=initializer_root,bootargs_root=bootargs_root,run_root=dt_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))
