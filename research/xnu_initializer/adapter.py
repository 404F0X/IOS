"""Extend the actual startup path with the tunable initializer and parser."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('initializer_trace',R.parent/'xnu_trace/adapter.py')
trace=importlib.util.module_from_spec(spec);spec.loader.exec_module(trace)
def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,trace_root,run_root,entry=None,extra_maps=()):
 return trace.run(bus,arch,frame,return_pc,artifact_root=artifact_root,qsort_root=qsort_root,run_root=trace_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))
