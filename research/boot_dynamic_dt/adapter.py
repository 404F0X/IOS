"""Join real SPTM DT readers to the argument producer on one caller Bus."""
import importlib.util
from pathlib import Path

R = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('dynamic_dt_argument_join', R.parent / 'sptm_boot_args/adapter.py')
arguments = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arguments)


def run(bus, arch, frame, return_pc, *, artifact_root, run_root, argument_root,
        extra_maps=()):
    """Resume the actual PC. All DT byte storage and input pointers are external.

    Runtime path/property matching and global publication are guest code.
    LDAPR uses the explicit address/width architecture operation inherited
    from sptm_boot_args. LDSETL performs a real sequential read/OR/write,
    emitting the existing atomic event after the committed store.
    """
    return arguments.run(bus, arch, frame, return_pc, artifact_root=artifact_root,
                         run_root=argument_root,
                         extra_maps=(Path(run_root), *extra_maps))
