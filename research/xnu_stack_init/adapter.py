"""Target stack_init, joined to the existing same-state startup dispatcher."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('stack_init_percpu',R.parent/'xnu_percpu/adapter.py')
percpu=importlib.util.module_from_spec(spec);spec.loader.exec_module(percpu)

def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,trace_root,initializer_root,bootargs_root,dt_root,startup_next_root,percpu_root,run_root,entry=None,extra_maps=()):
 return percpu.run(bus,arch,frame,return_pc,artifact_root=artifact_root,qsort_root=qsort_root,trace_root=trace_root,initializer_root=initializer_root,bootargs_root=bootargs_root,dt_root=dt_root,startup_next_root=startup_next_root,run_root=percpu_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))
