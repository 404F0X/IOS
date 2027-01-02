"""The target 260ac caller, parser and evaluator share one CPU/memory state."""
import ctypes
import functools
import importlib.util
import json
from pathlib import Path
from discover import B, ENTRY


@functools.lru_cache(maxsize=4)
def load_abi(artifact_root):
    path = Path(artifact_root) / 'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1/adapter.py'
    spec = importlib.util.spec_from_file_location('txm_shared_abi', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(bus, arch, frame, return_pc, *, artifact_root, map_directory, max_handoffs=128, extra_maps=()):
    """Resume at caller's PC; missing target code, memory and PAC remain stops."""
    root = Path(artifact_root)
    abi = load_abi(root)
    shared = abi.Frame.from_buffer(frame)
    assert ctypes.addressof(shared) == ctypes.addressof(frame)
    paths = (*map(Path, extra_maps), Path(map_directory),
             root / 'reconstruction/runtime/txm-context-parser-r173/integration-r1',
             root / 'reconstruction/runtime/txm-entitlements-evaluator-r174')
    engines = []
    code = dict(bus.code)
    for path in paths:
        words = {int(w[0], 16): bytes.fromhex(w[1]) for f in json.loads((path / 'source-receipt.json').read_text())['functions'] for w in f['words']}
        for pc, word in words.items():
            if pc in code and code[pc] != word:
                raise ValueError(('conflicting target words', pc))
        engine = abi.Native(bus, arch, shared, path / 'map.so')
        engines.append((path, words, engine))
        code.update(words)
    bus.code = code
    handoffs = []
    for _ in range(max_handoffs):
        if shared.pc == return_pc:
            return dict(returned=True, handoffs=handoffs, pc=shared.pc)
        choice = next((x for x in engines if shared.pc in x[1]), None)
        if choice is None:
            return dict(returned=False, handoffs=handoffs, pc=shared.pc, stop='unimplemented target PC')
        path, words, engine = choice
        start = shared.pc
        stop = engine.run(return_pc)
        handoffs.append(dict(module=path.name, entry=hex(start), exit=hex(shared.pc), stop=stop, error=int(shared.error), detail=hex(shared.detail)))
        if stop is not None and shared.error == 2:
            continue
        return dict(returned=stop is None and shared.pc == return_pc, handoffs=handoffs, pc=shared.pc, stop=stop)
    return dict(returned=False, handoffs=handoffs, pc=shared.pc, stop='researcher handoff limit')
