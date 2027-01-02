"""Run the full bounded handler on caller-owned R77 Frame/Bus state."""
import importlib.util
import ctypes
import functools
from pathlib import Path

ENTRY = 0x1917c


@functools.lru_cache(maxsize=4)
def load_abi(artifact_root):
    path = Path(artifact_root) / 'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1/adapter.py'
    spec = importlib.util.spec_from_file_location('ane_existing_abi', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(bus, arch, frame, *, artifact_root, map_directory, boundary=None):
    """Resume at frame.pc; missing local callees and memory stop explicitly.

    NZCV uses the established Frame ABI's low four bits. Stack bytes, manager,
    command, stack canary and architecture services are all caller inputs.
    """
    abi = load_abi(artifact_root)
    shared = abi.Frame.from_buffer(frame)
    assert ctypes.addressof(shared) == ctypes.addressof(frame)
    return abi.Native(bus, arch, shared, Path(map_directory) / 'map.so').run(boundary)
