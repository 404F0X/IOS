"""Actual eight-instruction callback, sharing the existing startup Frame/Bus."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('percpu_startup_next',R.parent/'xnu_startup_next/adapter.py')
startup=importlib.util.module_from_spec(spec);spec.loader.exec_module(startup)

def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,trace_root,initializer_root,bootargs_root,dt_root,startup_next_root,run_root,entry=None,extra_maps=()):
 return startup.run(bus,arch,frame,return_pc,artifact_root=artifact_root,qsort_root=qsort_root,trace_root=trace_root,initializer_root=initializer_root,bootargs_root=bootargs_root,dt_root=dt_root,run_root=startup_next_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))
