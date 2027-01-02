"""The public PE_init_platform candidate, decoded from exact target words."""
import json
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from inputs import OUT,B,bounds,read
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
lo,hi=bounds(B+0x8702e2c);assert lo==B+0x8702e2c
decoded=list(cs.disasm(read(lo,hi-lo),lo));assert len(decoded)*4==hi-lo
words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in decoded]
out=dict(functions=[dict(entry=hex(lo),end=hex(hi),words=words)])
(OUT/'discovery.json').write_text(json.dumps(out,indent=2))
(OUT/'discovery.asm').write_text('\n'.join(f'{w[0]}: {w[2]} {w[3]}' for w in words))
print(json.dumps(dict(entry=hex(lo),end=hex(hi),instructions=len(words))))
