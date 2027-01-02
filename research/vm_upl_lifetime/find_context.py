import json
import pathlib
import struct
import sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'vm_upl_target'))
from inputs import B, OUT, raw, segments, bounds, read
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
hits = []
for name, va, vm, off, size in segments:
    if name.rstrip(b'\0') != b'__TEXT_EXEC': continue
    for index, (word,) in enumerate(struct.iter_unpack('<I', raw[off:off+size-size%4])):
        if word & 0xffffffe0 != 0xd29aa0e0: continue
        pc = va + index * 4
        lo,hi = bounds(pc)
        words = [[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
                 for i in cs.disasm(read(max(lo,pc-40),min(hi,pc+56)-max(lo,pc-40)),max(lo,pc-40))]
        hits.append(dict(pc=hex(pc),entry=hex(lo),end=hex(hi),words=words))
(OUT/'context-candidates.json').write_text(json.dumps(hits,indent=2))
(OUT/'context-candidates.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in f['words']) for f in hits))
print(json.dumps(dict(candidates=len(hits),selected_context_writer='0xfffffe00080b8d48..0xfffffe00080b8d64')))
