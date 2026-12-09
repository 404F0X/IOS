"""DT initializer plus unchanged target R81 lookup/property implementation."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('dt_tunable_bootargs',R.parent/'xnu_bootargs/adapter.py')
bootargs=importlib.util.module_from_spec(spec);spec.loader.exec_module(bootargs)
def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,trace_root,initializer_root,bootargs_root,run_root,entry=None,extra_maps=()):
 platform=Path(artifact_root)/'reconstruction/firmware-runtime/pe-platform-r81'
 return bootargs.run(bus,arch,frame,return_pc,artifact_root=artifact_root,qsort_root=qsort_root,trace_root=trace_root,initializer_root=initializer_root,run_root=bootargs_root,entry=entry,extra_maps=(Path(run_root),platform,*extra_maps))
