"""Same R77 Frame/Bus adapter, with the local resource-index acquisition and queue pop included."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
import handler_adapter


def run(bus, arch, frame, *, artifact_root, map_directory, boundary=None):
    return handler_adapter.run(bus, arch, frame, artifact_root=artifact_root,
                               map_directory=map_directory, boundary=boundary)
