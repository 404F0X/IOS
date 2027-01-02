"""panic_init and its two small UUID/format wrappers, using existing helpers."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('panic_init_stack',R.parent/'xnu_stack_init/adapter.py')
stack=importlib.util.module_from_spec(spec);spec.loader.exec_module(stack)

def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,trace_root,initializer_root,bootargs_root,dt_root,startup_next_root,percpu_root,stack_init_root,run_root,entry=None,extra_maps=()):
 return stack.run(bus,arch,frame,return_pc,artifact_root=artifact_root,qsort_root=qsort_root,trace_root=trace_root,initializer_root=initializer_root,bootargs_root=bootargs_root,dt_root=dt_root,startup_next_root=startup_next_root,percpu_root=percpu_root,run_root=stack_init_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))
