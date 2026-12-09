"""Inspect the initializer and expose its direct-call boundary."""
import json
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from inputs import OUT,B,bounds,read
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
def function(entry):
 lo,hi=bounds(entry);assert lo==entry
 decoded=list(cs.disasm(read(lo,hi-lo),lo));assert len(decoded)*4==hi-lo
 return dict(entry=hex(lo),end=hex(hi),words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in decoded])
main=function(B+0x8730e98);callee=function(B+0x870136c);destinations=set()
for pc,raw,m,args in main['words']:
 if m in ('bl','b') and args.startswith('#'):
  target=int(args[1:],16)
  if not int(main['entry'],16)<=target<int(main['end'],16):destinations.add(target)
functions=[main,callee]
(OUT/'discovery.json').write_text(json.dumps(dict(functions=functions,direct_targets=[hex(x) for x in sorted(destinations)]),indent=2))
(OUT/'discovery.asm').write_text('\n\n'.join('\n'.join(f'{w[0]}: {w[2]} {w[3]}' for w in f['words']) for f in functions))
print(json.dumps([dict(entry=f['entry'],end=f['end'],instructions=len(f['words'])) for f in functions],indent=2))
