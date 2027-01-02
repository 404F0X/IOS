"""Further target tunable initializers sharing the existing startup state."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('tunable_tail_panic',R.parent/'xnu_panic_init/adapter.py')
panic=importlib.util.module_from_spec(spec);spec.loader.exec_module(panic)

def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,trace_root,initializer_root,bootargs_root,dt_root,startup_next_root,percpu_root,stack_init_root,panic_init_root,run_root,entry=None,extra_maps=()):
 return panic.run(bus,arch,frame,return_pc,artifact_root=artifact_root,qsort_root=qsort_root,trace_root=trace_root,initializer_root=initializer_root,bootargs_root=bootargs_root,dt_root=dt_root,startup_next_root=startup_next_root,percpu_root=percpu_root,stack_init_root=stack_init_root,run_root=panic_init_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))
