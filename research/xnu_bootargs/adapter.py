"""Add the real platform initializer; caller owns its BootArgs memory and ABI."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('bootargs_initializer',R.parent/'xnu_initializer/adapter.py')
initializer=importlib.util.module_from_spec(spec);spec.loader.exec_module(initializer)
PUBLISHER=0xfffffe0008702e2c
PUBLISHED_CHECKPOINT=0xfffffe0008702eb4
def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,trace_root,initializer_root,run_root,entry=None,extra_maps=()):
 return initializer.run(bus,arch,frame,return_pc,artifact_root=artifact_root,qsort_root=qsort_root,trace_root=trace_root,run_root=initializer_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))
