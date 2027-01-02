"""One-shot literal cold-block transcription for this exact owner function.

Produces straight-line Python source, not an instruction executor. Unknown
syntax aborts generation. No input firmware instruction is ever executed.
"""
import pathlib,re
D=pathlib.Path(__file__).resolve().parent
rows={}
for line in (D.parent/'sptm-complete.asm').read_text().splitlines():
 m=re.fullmatch(r'([0-9a-f]{16}) ([0-9a-f]{8}) (\S+)(?: (.*))?',line.strip())
 if m:rows[int(m[1],16)-0xfffffff027000000]=(m[2],m[3],m[4] or '')
ranges=[(0x8fae4,0x8fb48),(0x8fbf0,0x8fc40),(0x8fc40,0x8fc88),(0x8fc88,0x8fce8),(0x8fce8,0x8fd3c),(0x8fd3c,0x8fd58),(0x8fd58,0x8fd70),(0x8fd70,0x8fd88),(0x8fd88,0x8fe00),(0x8fe00,0x8fe18)]
def reg(t):
 if t in ('xzr','wzr'):return '0'
 if t=='sp':return "r.s['sp']"
 assert re.fullmatch('[xw][0-9]+',t),t
 return 'x['+t[1:]+']'+('&0xffffffff' if t[0]=='w' else '')
def dst(t):return "r.s['sp']" if t=='sp' else 'x['+t[1:]+']'
def val(t):return str(int(t[1:],0)) if t.startswith('#') else reg(t)
out=['"""Literal owner cold blocks generated from exact bound sptm-complete.asm."""','B=0xfffffff027000000','def diagnostic(r,entry):',' x=r.x']
for lo,hi in ranges:
 out.append(' if entry=='+hex(lo)+':')
 for pc in range(lo,hi,4):
  word,op,args=rows[pc];p=hex(pc);out.append('  # '+p+' '+word+' '+op+' '+args)
  if op=='nop':continue
  if op=='bl':
   out.append(f'  r.invoke({p},{int(args[1:],16)},{hex(pc+4)})');continue
  if op in ('adr','mov'):
   a,b=args.split(', ');out.append('  '+dst(a)+'=('+val(b)+')&'+('0xffffffff' if a[0]=='w' else '((1<<64)-1)'));continue
  if op in ('add','sub'):
   a,b,c=args.split(', ');out.append('  '+dst(a)+'=('+val(b)+('+' if op=='add' else '-')+val(c)+')&((1<<64)-1)');continue
  if op=='mrs':
   a,b=args.split(', ');out.append('  '+dst(a)+f'=r.a.read(B+{p},{b!r})');continue
  if op=='ldrb':
   a,b,off=re.fullmatch(r'(w\d+), \[(x\d+)(?:, #([^]]+))?\]',args).groups();out.append('  '+dst(a)+f'=r.read({p},'+reg(b)+'+'+str(int(off or '0',0))+',1)');continue
  if op in ('stp','str'):
   m=re.fullmatch(r'(.+), \[sp(?:, #([^]]+))?\]',args);assert m,(op,args)
   regs=m[1].split(', ');off=int(m[2] or '0',0)
   for j,a in enumerate(regs):out.append(f'  r.write({p},r.s["sp"]+{off+j*8},'+reg(a)+',8)')
   continue
  raise ValueError((p,op,args))
 out.append('  return')
out.append(' raise ValueError(("unknown owner diagnostic",hex(entry)))')
(D/'owner_diagnostics.py').write_text('\n'.join(out)+'\n')
print('literal diagnostic blocks:',len(ranges))
