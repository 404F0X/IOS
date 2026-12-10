"""Resume the caller-owned Frame/Bus through panic address translation."""
import json
from pathlib import Path
from runtime import TranslationArch
from receiver_adapter import load_abi


def run(bus, arch, frame, *, artifact_root, map_directory, boundary=0xfffffff027061008):
    if not isinstance(arch, TranslationArch) or arch.bus is not bus:
        raise ValueError('translation architecture must own this same bus')
    directory = Path(map_directory)
    receipt = json.loads((directory / 'source-receipt.json').read_text())
    code = dict(bus.code)
    for fn in receipt['functions']:
        for source_word in fn['words']:
            pc, word = int(source_word[0], 16), bytes.fromhex(source_word[1])
            if pc in code and code[pc] != word:
                raise ValueError(('conflicting translation word', pc))
            code[pc] = word
    abi = load_abi(Path(artifact_root))
    engine = abi.Native(bus, arch, frame, directory / 'map.so')
    bus.code = code
    arch.projection.code = code
    stop = engine.run(boundary)
    return dict(stop=stop, pc=frame.pc, error=frame.error, detail=frame.detail,
                reached_boundary=stop is None and frame.pc == boundary)
