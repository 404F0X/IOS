import pathlib,struct
from capstone import *
D=pathlib.Path(__file__).resolve().parent
payload=D.parent/'kernelcache.macho'
d=payload.read_bytes();o=32;segments=[]
for _ in range(struct.unpack_from('<I',d,16)[0]):
 c,n=struct.unpack_from('<II',d,o)
 if c==25:segments.append(struct.unpack_from('<16sQQQQ',d,o+8))
 o+=n
def read(v,n):
 s=next(s for s in segments if s[1]<=v and v+n<=s[1]+s[4])
 return d[s[3]+v-s[1]:s[3]+v-s[1]+n]
B=0xfffffe0000000000
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
import json
trace=json.loads((D.parent/'r29-fault/cases/a2-final-cpu-slot/trace.json').read_text())
pcs=[]
for row in trace:
 pc=int(row[0],0)
 if pc==B+0x81476f0:break
 pcs.append(pc)
manifest=json.loads((D.parent/'r29-fault/cases/a2-final-cpu-slot/executed-target-spans.json').read_text())
assert all(read(pc,4).hex()==manifest[hex(pc)] for pc in set(pcs)), 'executed source span mismatch'
ins={}
for pc in sorted(set(pcs)):
 i=next(cs.disasm(read(pc,4),pc));ins[pc-B]=i
# Discovery list contains only PCs actually selected by the ARM software trace.
for pc in set(json.loads((D/'suffix-pcs.json').read_text()))|{p for p in json.loads((D/'trace-positive.json').read_text()) if B<=int(p,0)<B+0xc000000}:
 pc=int(pc,0)
 if pc==B+0xa8c8cdc:continue
 i=next(cs.disasm(read(pc,4),pc),None)
 if i is None:raise ValueError(('decode',hex(pc),read(pc,4).hex()))
 ins[pc-B]=i
# Native C generation helpers. Unsupported instructions abort generation rather
# than becoming an executable default-success branch.
from capstone.arm64 import ARM64_OP_REG,ARM64_OP_IMM,ARM64_OP_MEM,ARM64_EXT_UXTW,ARM64_EXT_UXTB,ARM64_EXT_SXTW

def reg(n):
 n={'fp':'x29','lr':'x30'}.get(n,n)
 if n in ('xzr','wzr'):return '0'
 if n in ('sp','wsp'):return 's->sp'
 if n[0] in 'xw' and n[1:].isdigit():return ('(uint32_t)' if n[0]=='w' else '')+f's->x[{int(n[1:])}]'
 raise ValueError('register '+n)
def target(n,v):
 n={'fp':'x29','lr':'x30'}.get(n,n)
 if n in ('xzr','wzr'):return '(void)('+v+');'
 if n in ('sp','wsp'):return 's->sp='+v+';'
 if n[0] in 'xw' and n[1:].isdigit():return f's->x[{int(n[1:])}]='+ ('(uint32_t)('+v+')' if n[0]=='w' else v)+';'
 raise ValueError('target '+n)
def val(i,o):
 if o.type==ARM64_OP_IMM:return hex((o.imm << o.shift.value) & ((1<<64)-1))+'ULL'
 if o.type!=ARM64_OP_REG:raise ValueError('operand '+i.op_str)
 v=reg(i.reg_name(o.reg))
 if o.ext==ARM64_EXT_UXTW:v=f'(uint64_t)(uint32_t)({v})'
 elif o.ext==ARM64_EXT_UXTB:v=f'(uint64_t)(uint8_t)({v})'
 elif o.ext==ARM64_EXT_SXTW:v=f'(uint64_t)(int64_t)(int32_t)({v})'
 elif o.ext:raise ValueError('extension '+i.op_str)
 if o.shift.value:
  k=o.shift.value
  if o.shift.type==1:v=f'(({v})<<{k})'
  elif o.shift.type==3:v=f'(({v})>>{k})'
  elif o.shift.type==4:v=f'((int64_t)({v})>>{k})'
  else:raise ValueError('shift '+i.op_str)
 return v

def addr(i,o):
 m=o.mem;a=reg(i.reg_name(m.base)) if m.base else '0'
 if m.index:
  v=reg(i.reg_name(m.index))
  if o.ext==ARM64_EXT_UXTW:v=f'(uint64_t)(uint32_t)({v})'
  elif o.ext==ARM64_EXT_SXTW:v=f'(uint64_t)(int64_t)(int32_t)({v})'
  elif o.ext:raise ValueError('mem extension '+i.op_str)
  if o.shift.value:v=f'(({v})<<{o.shift.value})'
  a=f'({a}+{v})'
 return f'({a}+({m.disp}LL))'

def translate(i):
 m=i.mnemonic;o=i.operands;n=[i.reg_name(p.reg) if p.type==ARM64_OP_REG else '' for p in o]
 v=lambda k:val(i,o[k]);t=lambda k,e:target(n[k],e)
 bits=32 if n and n[0].startswith('w') else 64
 if m=='cinc':return t(0,f'({v(1)})+cond(s,{i.cc})')
 if m=='dc':return f'a=archop(s,{int.from_bytes(i.bytes,chr(108)+chr(105)+chr(116)+chr(116)+chr(108)+chr(101))}ULL,{v(1)},0);if(a!=64)stop(s,3,a);a=({v(1)})&~63ULL;for(unsigned j=0;j<64;j+=8)store(s,a+j,0,8);'
 if m=='movi' and n[0].startswith('v'):
  if o[1].imm!=0:raise ValueError('nonzero MOVI')
  return f'memset(s->q[{int(n[0][1:])}],0,16);'
 if m=='orr' and n[0].startswith('v'):
  return f'for(unsigned j=0;j<16;j++)s->q[{int(n[0][1:])}][j]=s->q[{int(n[1][1:])}][j]|s->q[{int(n[2][1:])}][j];'
 if m=='umaxv':
  return f'a=0;for(unsigned j=0;j<16;j++)if(a<s->q[{int(n[1][1:])}][j])a=s->q[{int(n[1][1:])}][j];memset(s->q[{int(n[0][1:])}],0,16);s->q[{int(n[0][1:])}][0]=a;'
 if m=='umov':return t(0,f's->q[{int(n[1][1:])}][{o[1].vector_index}]')
 if m=='bics':return f'a={v(1)};b=~({v(2)});c=a&b;flags(s,a,b,c,{bits},0,1);'+t(0,'c')
 if m=='ldxr':return t(0,f'load(s,{addr(i,o[1])},{8 if n[0][0]=="x" else 4})')
 if m=='clrex':return '(void)archop(s,'+str(int.from_bytes(i.bytes,'little'))+'ULL,0,0);'
 if m in ('nop','bti'):return ''
 if m in ('pacibsp','autibsp','xpaci'):return t(0,'archop(s,'+str(int.from_bytes(i.bytes,'little'))+'ULL,'+v(0)+',0)') if m=='xpaci' else 's->x[30]=archop(s,'+str(int.from_bytes(i.bytes,'little'))+'ULL,s->x[30],s->sp);'
 if m=='retab':return f's->x[30]=archop(s,{int.from_bytes(i.bytes,"little")}ULL,s->x[30],s->sp);s->pc=s->x[30];continue;'
 if m=='wfe':return f'(void)archop(s,{int.from_bytes(i.bytes,"little")}ULL,0,0);'
 if m=='paciza':return t(0,f'archop(s,{int.from_bytes(i.bytes,"little")}ULL,{v(0)},0)')
 if m=='pacia':return t(0,f'archop(s,{int.from_bytes(i.bytes,"little")}ULL,{v(0)},{v(1)})')
 if m in ('ret',):return 's->pc=s->x[30];continue;'
 if m=='ubfiz':return t(0,f'(({v(1)})&{hex((1<<o[3].imm)-1)}ULL)<<{o[2].imm}')
 if m=='mov':return t(0,v(1))
 if m=='movk':
  sh=o[1].shift.value;mask=65535<<sh
  return t(0,f'(({v(0)})&~{hex(mask)}ULL)|({hex(o[1].imm)}ULL<<{sh})')
 if m in ('adr','adrp'):return t(0,v(1))
 if m in ('add','sub','and','orr','eor','orn','adds','subs','ands'):
  op={'add':'+','sub':'-','and':'&','orr':'|','eor':'^','orn':'|'}[m.rstrip('s') if m not in ('orr',) else m]
  r=v(2);r=f'~({r})' if m=='orn' else r
  expr=f'({v(1)}){op}({r})'
  if m.endswith('s'):
   return f'a={v(1)};b={r};c=a{op}b;flags(s,a,b,c,{bits},{1 if m=="subs" else 0},{1 if m=="ands" else 0});'+t(0,'c')
  return t(0,expr)
 if m in ('cmp','cmn','tst','ccmp'):
  w=32 if n[0].startswith('w') else 64;sub=m in ('cmp','ccmp');logic=m=='tst';op='&' if logic else '-' if sub else '+'
  f=f'a={v(0)};b={v(1)};c=a{op}b;flags(s,a,b,c,{w},{int(sub)},{int(logic)});'
  if m=='ccmp':f=f'if(cond(s,{i.cc})){{'+f+'}else{s->nzcv='+str(o[2].imm)+';}'
  return f
 if m in ('mvn','neg','sxtw'):return t(0,{'mvn':f'~({v(1)})','neg':f'0-({v(1)})','sxtw':f'(int64_t)(int32_t)({v(1)})'}[m])
 if m in ('lsl','lsr','asr'):
  op='<<' if m=='lsl' else '>>';a=f'(int64_t)({v(1)})' if m=='asr' else v(1)
  return t(0,f'({a}){op}(({v(2)})&{bits-1})')
 if m in ('ubfx','sbfx','bfi','bfxil'):
  sh=o[2].imm;k=o[3].imm;mask=(1<<k)-1
  if m=='ubfx':e=f'(({v(1)})>>{sh})&{hex(mask)}ULL'
  elif m=='sbfx':e=f'(int64_t)(((uint64_t)({v(1)})>>{sh})<<{64-k})>>{64-k}'
  elif m=='bfi':e=f'(({v(0)})&~{hex(mask<<sh)}ULL)|((({v(1)})&{hex(mask)}ULL)<<{sh})'
  else:e=f'(({v(0)})&~{hex(mask)}ULL)|((({v(1)})>>{sh})&{hex(mask)}ULL)'
  return t(0,e)
 if m in ('mul','madd','smaddl','umaddl','umull'):
  a=v(1);b=v(2)
  if m=='smaddl':a=f'(int64_t)(int32_t)({a})';b=f'(int64_t)(int32_t)({b})'
  if m in ('umaddl','umull'):a=f'(uint64_t)(uint32_t)({a})';b=f'(uint64_t)(uint32_t)({b})'
  return t(0,f'({a})*({b})'+('+'+v(3) if len(o)>3 else ''))
 if m=='clz':return t(0,f'({v(1)})?'+(f'__builtin_clz((uint32_t)({v(1)})):32' if bits==32 else f'__builtin_clzll({v(1)}):64'))
 if m in ('csel','csinc','cset','csetm'):
  if m in ('cset','csetm'):return t(0,f'cond(s,{i.cc})'+('*~0ULL' if m=='csetm' else ''))
  return t(0,f'cond(s,{i.cc})?({v(1)}):(({v(2)})'+('+1' if m=='csinc' else '')+')')
 if m.startswith('b.'):
  return f'if(cond(s,{i.cc})){{s->pc={v(0)};continue;}}'
 if m in ('b','bl','blr','br','braa','blraa','blraaz'):
  dest=v(0)
  if m in ('braa','blraa'):dest=f'archop(s,{int.from_bytes(i.bytes,"little")}ULL,{v(0)},{v(1)})'

  if m=='blraaz':dest=f'archop(s,{int.from_bytes(i.bytes,"little")}ULL,{v(0)},0)'
  if m in ('blr','blraa','blraaz'):return f'a={dest};s->x[30]=s->pc+4;s->pc=a;continue;'
  if m in ('bl',):return f's->x[30]=s->pc+4;s->pc={dest};continue;'
  return f's->pc={dest};continue;'
 if m in ('cbz','cbnz','tbz','tbnz'):
  e=v(0)
  if m.startswith('tb'):e=f'({e})&(1ULL<<{o[1].imm})'
  return f'if(({e})'+('!=' if m in ('cbnz','tbnz') else '==')+f'0){{s->pc={v(len(o)-1)};continue;}}'
 if m.startswith(('ldr','ldur','ldar','ldapr','str','stur','stlr','ldp','stp','ldnp','stnp')):
  pair=m in ('ldp','stp','ldnp','stnp');load=m.startswith('ld');idx=2 if pair else 1;mo=o[idx]
  width=1 if m.endswith('b') else 2 if m.endswith('h') else 4 if m=='ldrsw' or n[0].startswith('w') else 16 if n[0].startswith('q') else 8
  a=addr(i,mo) if mo.type==ARM64_OP_MEM else val(i,mo)
  code=f'a={a};'
  for k in range(2 if pair else 1):
   ak=f'a+{width*k}';rk=n[k]
   if rk.startswith(('q','d')):
    ix=int(rk[1:]);code+=(f'memset(s->q[{ix}],0,16);' if load and width<16 else '');code+=f'{"readmem" if load else "writemem"}(s,{ak},s->q[{ix}],{width});'
   elif load:
    vv=f'load(s,{ak},{width})';vv=f'(int64_t)(int32_t)({vv})' if m=='ldrsw' else vv;code+=t(k,vv)
   else:code+=f'store(s,{ak},{v(k)},{width});'
  if i.writeback:
   base=i.reg_name(mo.mem.base)
   code+=target(base,reg(base)+'+'+val(i,o[-1]) if o[-1].type==ARM64_OP_IMM else 'a')
  return code
 if m in ('cas','casl','cash','casa'):
  width=2 if m=='cash' else 4 if n[0].startswith('w') else 8
  return f'a={addr(i,o[2])};b={v(0)};c={v(1)};'+t(0,f'atomic(s,a,b,c,{width},0)')
 if m.startswith('ldadd'):
  width=2 if m.endswith('h') else 4 if n[0].startswith('w') else 8
  return f'a={addr(i,o[2])};b={v(0)};'+t(1,f'atomic(s,a,b,0,{width},1)')
 if m=='mrs':return t(0,f'archop(s,{int.from_bytes(i.bytes,"little")}ULL,0,0)')
 if m in ('msr','dsb','dmb','isb','tlbi','sys'):
  operand=v(len(o)-1) if o and o[-1].type==ARM64_OP_REG else '0'
  return ('s->sp=' if m=='msr' and 'spsel' in i.op_str else '(void)')+f'archop(s,{int.from_bytes(i.bytes,"little")}ULL,{operand},0);'
 if m in ('brk','udf'):return 'stop(s,4,s->pc);'
 raise ValueError(m+' '+i.op_str)

if __name__=='__main__':
 errors=[];out=[]
 for pc,i in sorted(ins.items()):
  try:out.append(f'case {hex(B+pc)}ULL: /* {i.mnemonic} {i.op_str} */ '+translate(i)+'break;')
  except Exception as e:errors.append((hex(pc),str(e)))
 if errors:
  print('UNSUPPORTED',errors[:50],len(errors));raise SystemExit(1)
 (D/'lifted.inc').write_text('\n'.join(out))

