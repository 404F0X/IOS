"""SPTM argument producer on the existing XNU Frame/Bus/Arch ABI.

Callers retain actual PC, registers, memory and architecture state. No entry,
source byte, object address, stage or cursor is injected here. The raw object's
X2 handoff remains stopped at 60eb0 until a real transition provider exists.
"""
from pathlib import Path
import importlib.util

R = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('sptm_args_xnu_abi', R.parent / 'xnu_bootstrap/adapter.py')
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)


def run(bus, arch, frame, return_pc, *, artifact_root, run_root, extra_maps=()):
    """Execute only the supplied real prestate; absent operations stop.

    LDAPR is passed to arch.operation(pc, original_word, address, width).
    Its provider must perform an RCpc acquire on the same Bus backing and
    return the observed value. MRS/MSR/PAC use the established explicit ABI.
    No provider or full-frame semantics are invented for 60eb0's custom word.
    """
    return bootstrap.run(bus, arch, frame, return_pc, artifact_root=artifact_root,
                         extra_maps=(Path(run_root), *extra_maps))


def resume_xnu_publication(bus, arch, frame, *, artifact_root, run_root):
    """Consume genuine post-handoff arm_init X21 using the existing real copy.

    The caller must already be at the actual 814f6f8 prestate; this function
    supplies neither that state nor a transition from SPTM. All 0x188 source
    bytes must be readable through the caller's Bus at its actual X21.
    """
    if frame.pc != 0xfffffe000814f6f8:
        raise ValueError('requires genuine arm_init prestate at 814f6f8')
    return run(bus, arch, frame, 0xfffffe000814f718,
               artifact_root=artifact_root, run_root=run_root)
