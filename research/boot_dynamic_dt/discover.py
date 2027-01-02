"""Bounded named boot-payload string search and SPTM DT source extraction."""
import json
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from inputs import P, OUT, B, read, cstring

names = ('CL4-entry', 'CL4-rx', 'CL4-virt', 'BootKC-ro', 'BootKC-le', 'TXM-ro', 'mBoot')
paths = [P / 'firmware' / name for name in (
    'iBoot.j717.RELEASE.im4p.payload', 'iBootData.j717.RELEASE.im4p.payload',
    'LLB.j717.RELEASE.im4p.payload', 'exclavecore_bundle.t8132.RELEASE.im4p.payload',
    'exclavecore_bundle.t8132.RELEASE.restore.im4p.payload')]
paths += sorted((P / 'reconstruction/firmware-runtime/layout-extracted').glob('exclavecore_bundle*.bin'))
results = []
for path in paths:
    data = path.read_bytes(); hits = {}; folded = data.lower()
    for name in names:
        needle = name.lower().encode() if name == 'mBoot' else name.encode()
        haystack = folded if name == 'mBoot' else data
        start = 0; offsets = []
        while True:
            pos = haystack.find(needle, start)
            if pos < 0:
                break
            offsets.append(hex(pos)); start = pos + len(name)
        if offsets:
            hits[name] = offsets
    results.append(dict(path=str(path.relative_to(P)), size=len(data), hits=hits))
cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
spans = ((0x72440, 0x729f8), (0x73638, 0x736fc), (0x6dc94, 0x6dd18))
(OUT / 'dt-source.asm').write_text('\n\n'.join('\n'.join(f'{hex(i.address)} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in cs.disasm(read(B + lo, hi - lo), B + lo)) for lo, hi in spans))
info = dict(payload_string_search=results, query_mode='exact case-sensitive property names; mBoot case-insensitive', static_dt_wrapper_pointer=dict(address=hex(B + 0x589a0), on_disk_word=hex(struct.unpack('<Q', read(B + 0x589a0, 8))[0])), dt_node_path=cstring(0x6b74), published_arguments=dict(address=hex(B + 0x58258), dt_pointer_offset='0x60', dt_size_offset='0x68'))
(OUT / 'discovery.json').write_text(json.dumps(info, indent=2))
print(json.dumps(dict(hits=[r for r in results if r['hits']], static_dt_wrapper_pointer=info['static_dt_wrapper_pointer'], dt_node_path=info['dt_node_path']), indent=2))
