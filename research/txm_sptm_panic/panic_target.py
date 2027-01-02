"""Two exact firmware images and the SPTM panic receiver's finite code spans."""
import importlib.util
from pathlib import Path

B = 0xfffffff027000000
TB = 0xfffffff017000000
SPANS = ((0x60ab8, 0x60b60), (0x64400, 0x64404),
         (0x61904, 0x6194c), (0x619a4, 0x61a08), (0x60fa4, 0x60fec))


def images(root):
    path = Path(__file__).resolve().parents[1] / 'ane/ane_inspect.py'
    spec = importlib.util.spec_from_file_location('panic_macho', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = []
    for name, uuid in (('sptm.t8132.release.im4p.payload', 'd7b130b0-aa5f-3650-9f39-44c9a423826e'),
                       ('txm.iphoneos.release.im4p.payload', 'fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34')):
        raw = (root / 'firmware' / name).read_bytes()
        parsed = module.macho(raw)
        if parsed is None or parsed['uuid'] != [uuid]:
            raise ValueError(('different target', name))
        result.append((raw, parsed))
    return result


def image_read(sources, address, size):
    for raw, parsed in sources:
        for s in parsed['segments']:
            base = int(s['vmaddr'], 16)
            if base <= address and address + size <= base + s['filesize']:
                start = s['fileoff'] + address - base
                return raw[start:start + size]
    raise KeyError(('not file backed', hex(address), size))
