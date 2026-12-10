"""exclaves_check_sk plus an explicit resume interface to its real publisher."""
from pathlib import Path
import importlib.util
R=Path(__file__).resolve().parent;B=0xfffffe0000000000
spec=importlib.util.spec_from_file_location('sk_bootstrap_tail',R.parent/'xnu_tunable_tail/adapter.py')
tail=importlib.util.module_from_spec(spec);spec.loader.exec_module(tail)

def run(bus,arch,frame,return_pc,*,artifact_root,qsort_root,trace_root,initializer_root,bootargs_root,dt_root,startup_next_root,percpu_root,stack_init_root,panic_init_root,tunable_tail_root,run_root,entry=None,extra_maps=()):
 return tail.run(bus,arch,frame,return_pc,artifact_root=artifact_root,qsort_root=qsort_root,trace_root=trace_root,initializer_root=initializer_root,bootargs_root=bootargs_root,dt_root=dt_root,startup_next_root=startup_next_root,percpu_root=percpu_root,stack_init_root=stack_init_root,panic_init_root=panic_init_root,run_root=tunable_tail_root,entry=entry,extra_maps=(Path(run_root),*extra_maps))

def resume_sptm_publication(bus,arch,frame,**runtime_roots):
 """Resume real arm_init prestate at 814f6f8 through the SPTMArgs store.

 frame.x[21] is the actual caller SPTM bootstrap-argument pointer, previously
 copied from arm_init X1 at 814f6a8. The caller supplies its complete mapped
 0x188 bytes. This API sets no registers and declares no memory. Existing
 target code copies the object and publishes its static destination pointer.
 """
 if frame.pc!=B+0x814f6f8:raise ValueError('requires actual arm_init prestate at 814f6f8')
 return run(bus,arch,frame,B+0x814f718,**runtime_roots)
