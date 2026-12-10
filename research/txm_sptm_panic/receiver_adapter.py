"""Resume target code on the caller's Frame/Bus; never install an entry state."""
from functools import lru_cache
import importlib.util
import json
from pathlib import Path


@lru_cache(maxsize=4)
def load_abi(artifact_root):
    path = Path(artifact_root) / 'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1/adapter.py'
    spec = importlib.util.spec_from_file_location('sptm_panic_abi', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(bus, arch, frame, boundary, *, artifact_root, map_directory):
    directory = Path(map_directory)
    receipt = json.loads((directory / 'source-receipt.json').read_text())
    words = {int(w[0], 16): bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    for pc, word in words.items():
        if pc in bus.code and bus.code[pc] != word:
            raise ValueError(('conflicting target word', pc))
    bus.code.update(words)
    abi = load_abi(artifact_root)
    stop = abi.Native(bus, arch, frame, directory / 'map.so').run(boundary)
    return dict(stop=stop, pc=frame.pc, error=frame.error, detail=frame.detail,
                reached_boundary=stop is None and frame.pc == boundary)
