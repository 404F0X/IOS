"""Extend the qsort/bootstrap join with the exact early-trace map."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('trace_qsort',R.parent/'xnu_qsort/adapter.py')
qsort=importlib.util.module_from_spec(spec);spec.loader.exec_module(qsort)
def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,run_root,entry=None,extra_maps=()):
 return qsort.run(bus,arch,frame,return_pc,artifact_root=artifact_root,run_root=qsort_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))
