"""The new writer uses the existing shared Frame/Bus ANE adapter unchanged."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
import handler_adapter

ENTRY = 0x1A554


def run(bus, arch, frame, *, artifact_root, map_directory, boundary=None):
    """Caller sets PC, X0=manager, W1=endpoint, W2=state, SP and X30.

    All writes are executed by the lifted target words. No manager/state/ring
    value is installed by this adapter.
    """
    return handler_adapter.run(bus, arch, frame, artifact_root=artifact_root,
                               map_directory=map_directory, boundary=boundary)
