"""Inspectable finite declarations only: no Frame/context/native objects."""
import re,hashlib,struct
KEYS={k:('NONPRODUCTION:R119:'+k).encode() for k in ('ia','ib','da','db')}
def cases_for(row):
 if row['handler'].startswith('provider:'):return [{'id':'boundary','index':0,'flags':0}]
 m=row['mnemonic'];condition=m[2:] if m.startswith('b.') else row['operands'].split(',')[-1].strip() if m in ('csel','cset','ccmp') else None
 if condition is not None:
  true,false={'eq':(4,0),'ne':(0,4),'hi':(2,0)}[condition]
  return [{'id':condition+'-true','index':0,'flags':true},{'id':condition+'-false','index':1,'flags':false}]
 return [{'id':'pattern-A','index':0,'flags':0},{'id':'pattern-B','index':1,'flags':15}]
def declaration(pc,row,case):
 mode=case['index'];m=row['mnemonic'];args=[x.strip() for x in row['operands'].split(',')]
 regs=[((0xa5a5000000000000|(0x11223300+j*0x010101)) if mode==0 else (0x5a5a000080000001+j*0x10203)) for j in range(31)]
 regs[30]=0x300000
 memory=re.search(r'\[([^\]]+)\]',row['operands'])
 if memory:
  fields=[x.strip() for x in memory[1].split(',')]
  if fields[0]!='sp':regs[int(fields[0][1:])]=0x200100 if mode==0 else 0x200280
  if len(fields)>1 and fields[1].startswith(('w','x')):regs[int(fields[1][1:])]=3 if mode==0 else 11
 if m in ('cbz','cbnz'):
  r=args[0];regs[int(r[1:])]=(0xdeadbeef00000000 if r.startswith('w') else 0) if mode==0 else 0x80000001
 if m in ('tbz','tbnz'):
  bit=int(args[1].lstrip('#'),0);regs[int(args[0][1:])]=((1<<64)-1)^(1<<bit) if mode==0 else 1<<bit
 if m=='csel':
  if args[1] not in ('xzr','wzr'):regs[int(args[1][1:])]=0x1234567889abcdef
  if args[2] not in ('xzr','wzr'):regs[int(args[2][1:])]=0xfedcba9876543210
 if m=='ccmp':
  regs[int(args[0][1:])]=1
  if args[1].startswith(('w','x')):regs[int(args[1][1:])]=2
 if m in ('add','sub','subs') and memory is None and args[1]!='sp':
  # Explicit low32 wrap/sign boundaries; high32 discriminates W writes.
  regs[int(args[1][1:])]=0xaaaaaaaaffffffff if mode==0 else 0x5555555580000000 if args[1]!='sp' else regs[0]
 if m=='clz':regs[int(args[1][1:])]=0 if mode==0 else 0x8000000080000000
 if m in ('lsl','lsr'):regs[int(args[1][1:])]=0xdeadbeef80000001 if mode==0 else 0x13579bdf2468ace1
 if m=='movk':regs[int(args[0][1:])]=0xa55ac33cf00f9669 if mode==0 else 0x5aa53cc30ff06996
 sp=0x203000;tokens={}
 if m in ('autibsp','retab'):
  token=int.from_bytes(hashlib.sha256(KEYS['ib']+struct.pack('<QQ',0x300000,sp)+b'ib').digest()[:8],'little');tokens['ib',sp,token]=0x300000;regs[30]=token
 return {'pc':pc,'regs':regs,'sp':sp,'nzcv':case['flags'],'memory':bytes(((i*37+(i>>8)*13+0x5b)&255) for i in range(0x4000)),'tokens':tokens,'arch':{'tpidr_el1':0x200000}}

