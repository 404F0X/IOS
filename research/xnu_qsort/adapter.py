"""Join complete target qsort to the existing bootstrap Frame/Bus/Arch."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('qsort_bootstrap',R.parent/'xnu_bootstrap/adapter.py')
bootstrap=importlib.util.module_from_spec(spec);spec.loader.exec_module(bootstrap)
def run(bus,arch,frame,return_pc,*,artifact_root,run_root,entry=None,extra_maps=()):
 return bootstrap.run(bus,arch,frame,return_pc,artifact_root=artifact_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))
