"""Readable local instruction semantics. Only exact bound records reach here."""
import re
from state import MissingResource,NeedPolicy,TerminalReturn
MASK=(1<<64)-1
HANDLERS={'add','sub','subs','and','ands','orr','eor','cmp','ccmp','tst','mov','movk','movi','adrp','lsl','lsr','clz','bfxil','cset','csel','b','b.eq','b.ne','b.hi','cbz','cbnz','tbz','tbnz','ldr','ldrb','ldrh','str','strb','ldp','stp','mrs','autibsp','retab'}
def parts(text):return [s.strip() for s in re.split(r',\s*(?![^\[]*\])',text)]
def number(s):
 s=s.lstrip('#');return int(s,16) if s.startswith(('0x','-0x')) else int(s)
def execute(c,row):
 f=c.frame;m=row['mnemonic'];args=parts(row['operands']);pc=f.pc;nextpc=pc+4
 def bits(r):return 32 if r.startswith('w') else 128 if r.startswith(('q','v')) else 64
 def get(r):
  r=r.strip()
  if r.startswith('#'):return number(r)
  if r in ('xzr','wzr'):return 0
  if r=='sp':return f.sp
  if r.startswith(('q','v')):return int.from_bytes(bytes(f.q[int(r[1:].split('.')[0])]),'little')
  return int(f.x[int(r[1:])])&((1<<bits(r))-1)
 def put(r,v):
  v&=(1<<bits(r))-1
  if r in ('xzr','wzr'):return
  if r=='sp':f.sp=v
  elif r.startswith(('q','v')):f.q[int(r[1:].split('.')[0])][:]=v.to_bytes(16,'little')
  else:f.x[int(r[1:])]=v
 def cond(cc):
  z=bool(f.nzcv&4);carry=bool(f.nzcv&2)
  return {'eq':z,'ne':not z,'hi':carry and not z}[cc]
 def operand(index):
  v=get(args[index])
  if len(args)>index+1:
   shift=args[index+1].split();n=number(shift[1]);v=v>>n if shift[0]=='lsr' else v<<n
  return v
 def logicflags(v,b):f.nzcv=(8 if v&(1<<(b-1)) else 0)|(4 if v==0 else 0)
 if m in ('add','sub','subs','and','ands','orr','eor'):
  a=get(args[1]);b=operand(2);width=bits(args[0]);mask=(1<<width)-1
  if m=='add':v=a+b
  elif m in ('sub','subs'):v=a-b
  elif m in ('and','ands'):v=a&b
  elif m=='orr':v=a|b
  else:v=a^b
  if m=='subs':c.cmp(a,b,width)
  elif m=='ands':logicflags(v&mask,width)
  put(args[0],v)
 elif m=='cmp':c.cmp(get(args[0]),get(args[1]),bits(args[0]))
 elif m=='ccmp':
  if cond(args[3]):c.cmp(get(args[0]),get(args[1]),bits(args[0]))
  else:f.nzcv=number(args[2])
 elif m=='tst':logicflags(get(args[0])&get(args[1]),bits(args[0]))
 elif m=='mov':put(args[0],get(args[1]))
 elif m=='movk':
  n=number(args[2].split()[1]) if len(args)>2 else 0;put(args[0],(get(args[0])&~(0xffff<<n))|(get(args[1])<<n))
 elif m=='movi':put(args[0],get(args[1]))
 elif m=='adrp':put(args[0],get(args[1]))
 elif m in ('lsl','lsr'):put(args[0],get(args[1])<<get(args[2]) if m=='lsl' else get(args[1])>>get(args[2]))
 elif m=='clz':put(args[0],bits(args[1])-get(args[1]).bit_length())
 elif m=='bfxil':
  lsb=number(args[2]);width=number(args[3]);mask=(1<<width)-1;put(args[0],(get(args[0])&~mask)|((get(args[1])>>lsb)&mask))
 elif m=='cset':put(args[0],int(cond(args[1])))
 elif m=='csel':put(args[0],get(args[1]) if cond(args[3]) else get(args[2]))
 elif m=='b':nextpc=number(args[0])
 elif m.startswith('b.'):
  if cond(m[2:]):nextpc=number(args[0])
 elif m in ('cbz','cbnz'):
  if (get(args[0])==0)==(m=='cbz'):nextpc=number(args[1])
 elif m in ('tbz','tbnz'):
  if bool(get(args[0])&(1<<number(args[1])))==(m=='tbnz'):nextpc=number(args[2])
 elif m=='mrs':
  register=args[1]
  if register not in c.i.arch.registers:raise MissingResource(register)
  put(args[0],c.i.arch.registers[register])
 elif m in ('autibsp','retab'):
  destination=c.i.software_pac.auth(f.x[30],f.sp,'ib')
  if m=='retab':return TerminalReturn(destination)
  f.x[30]=destination
 elif m in ('ldr','ldrb','ldrh','str','strb','ldp','stp'):
  if c.i.profile.ordinary_policy!='software-aligned-all-or-none-beat':raise NeedPolicy('ordinary-memory-policy')
  pair=m in ('ldp','stp');mem=args[2] if pair else args[1]
  fields=parts(mem.strip('[]!'));base=fields[0];address=get(base)
  if len(fields)>1:
   offset=get(fields[1])
   if len(fields)>2:
    ext=fields[2].split();offset=(offset&0xffffffff) if ext[0]=='uxtw' else offset
    if len(ext)>1:offset<<=number(ext[1])
   address=(address+offset)&MASK
  regs=args[:2] if pair else args[:1];width=1 if m in ('ldrb','strb') else 2 if m=='ldrh' else bits(regs[0])//8
  if pair and c.i.profile.pair_policy!='software-ordered-8byte-beats-retain-completed':raise NeedPolicy('pair-policy')
  # Vector pair elements are explicitly decomposed under declared software
  # ordered8B policy; this does not claim hardware M4 atomicity/fault behavior.
  beats=[]
  for j,r in enumerate(regs):
   for k in range(0,width,8):beats.append((r,address+j*width+k,min(width-k,8),k))
  while c.beat<len(beats):
   r,va,n,k=beats[c.beat];c.phase='memory-beat-'+str(c.beat)
   if m.startswith('ld'):put(r,c.read(va,n))
   else:c.write(va,get(r)>>(8*k),n)
   c.beat+=1
  if mem.endswith('!'):put(base,address)
 else:raise AssertionError('classified handler missing '+m)
 return nextpc
