"""Run the type-4 caller, full dispatch and accepted handler in one map."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
import handler_adapter

CALLER_ENTRY = 0x25B90
DISPATCH_ENTRY = 0x171E4


def run(bus, arch, frame, *, artifact_root, map_directory, boundary=None):
    """Entry is caller-owned; no register, branch target or memory is installed."""
    return handler_adapter.run(bus, arch, frame, artifact_root=artifact_root,
                               map_directory=map_directory, boundary=boundary)
