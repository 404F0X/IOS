"""TXM local constructor; external authority is never synthesized."""
import json,pathlib
B=0xfffffff017000000
TABLES=json.loads((pathlib.Path(__file__).parent.parent/'tables.json').read_text())
class Unsupported(Exception):pass
class Fatal(Exception):pass
class Inputs:
 def __init__(self,tree=None,bootargs=None):self.tree=tree;self.bootargs=bootargs
 def prop(self,path,name):
  if self.tree is None:raise Unsupported('actual DeviceTree context10458/ready10468 and 41834/41a4c result required')
  if path not in self.tree:raise Fatal(0x29 if path=='/chosen' else 0x2a)
  return self.tree[path].get(name)
 def flag(self,name):
  p=self.prop('/chosen',name)
  return int(p is not None and len(p)==4 and int.from_bytes(p,'little')!=0)
 def device(self):
  p=self.prop('/','model')
  if p is None:return 1
  if not p or b'\0' not in p:raise Fatal(0x19)
  p=p.split(b'\0')[0]
  for token,kind in [(b'Mac',0),(b'iPhone',1),(b'iPad',2),(b'Watch',3),(b'AppleTV',4),(b'RealityDevice',5),(b'iBridge',6)]:
   if token in p:return kind
  return 1
 def restore(self):
  if self.bootargs is None:raise Unsupported('actual bootargs pointer10670/bounded NUL string required')
  if b'\0' not in self.bootargs:raise Fatal(0x19)
  s=self.bootargs.split(b'\0')[0];start=0
  while True:
   i=s.find(b'-restore',start)
   if i<0:return 8
   start=i+1
   if i and s[i-1] not in b' \t\n\r\v\f':continue
   tail=s[i+8:]
   if not tail:return 0
   j=0
   while j<len(tail) and tail[j] in b' \t\n\r\v\f':j+=1
   if j==0 and tail[:1]!=b'=':continue
   if tail[j:j+1]!=b'=':return 0
   return 0 if j>0 and not tail[j+1:] else 8
 def pacia(self,target,modifier):raise Unsupported(f'actual PACIA key/result required target={target:x} modifier={modifier:x}')
 def parser(self,fn,*args):raise Unsupported(f'actual local parser dependency {fn:x} state/result required')

def construct(memory,inputs):
 if len(memory)!=0x140000:raise ValueError('state size')
 m=bytearray(memory);trace=[];pc=0
 def put(off,data):m[off:off+len(data)]=data;trace.append({'write':hex(off),'hex':data.hex()})
 def u(off,n,v):put(off,int(v).to_bytes(n,'little'))
 def call(at,fn,*args):
  nonlocal pc
  pc=at;trace.append({'call_pc':hex(B+at),'function':fn.__name__});return fn(*args)
 def signed(at,off,target,modifier):u(off,8,call(at,inputs.pacia,B+target,modifier))
 def initialize_udid():
  inputs.prop('/chosen','__lookup_only__')
  version=inputs.prop('/product','udid-version')
  if version is None or len(version)!=4 or int.from_bytes(version,'little')!=2:return
  chip=inputs.prop('/chosen','chip-id')
  if chip is None or len(chip)<4:return
  unique=inputs.prop('/chosen','unique-chip-id')
  if unique is None or len(unique)<8:return
  # 2157c forwards to bounded formatter2487c. Keep its state/return external.
  data=inputs.parser(0x2487c,0x20,b'%08X-%016llX',chip[:4],unique[:8])
  if not isinstance(data,bytes) or len(data)>32:raise ValueError('formatter bounded writes')
  put(0x105b8,data)
 def context260ac():
  put(0x10620,bytes(64))
  # Fixed nonnull parameters:10470,c6c4,299. Preserve underlying parser
  # output mutations in shared m; do not turn an unknown parser into success.
  r,context=inputs.parser(0x50c70,m,B+0x10470,B+0xc6c4,B+0xc7ef)
  sentinel=int.from_bytes(m[0x5c228:0x5c230],'little')
  if r!=sentinel:return 0x50140
  if len(context)!=24:raise ValueError('parser context size')
  result=inputs.parser(0x50f2c,m,B+0x10470,context,B+0x10620)
  sentinel=int.from_bytes(m[0x5c228:0x5c230],'little')
  return 0x40 if result==sentinel else 0x60140
 try:
  u(0x10688,1,0);u(0x104b8,1,call(0x1b234,inputs.flag,'research-enabled'))
  kind=call(0x1b23c,inputs.device);u(0x1042d,1,kind)
  if kind>6:raise Fatal('unsupported device type')
  if kind==0:u(0x10688,1,1)
  data=bytes.fromhex(TABLES[str(kind or 2)]['hex']);put(0x10550,data[:32]);put(0x10570,data[32:])
  u(0x10590,8,B+0x10550);u(0x105a0,8,B+0x10470)
  platform=call(0x1b324,inputs.flag,'amfi-only-platform-code');restore=call(0x1b334,inputs.restore)
  if restore&65535==0 or platform&1:u(0x10554,1,1)
  put(0x1042b,m[0x10554:0x10555])
  signed(0x1b378,0x10598,0x1b1c8,0xa51f);signed(0x1b38c,0x105a8,0x1cb00,0x7e51)
  u(0x105b0,1,1);put(0x105b8,bytes(32));call(0x1b3a8,initialize_udid)
  if m[0x10581]:
   rc=call(0x1b3d0,context260ac)
   if rc&0xff00:raise Fatal((0xf1,rc))
   signed(0x1b3e8,0x105d8,0x1b12c,0x4151);signed(0x1b3fc,0x105e0,0x1c7c8,0x307a);u(0x105e8,8,B+0x10620)
  if m[0x10582]:signed(0x1b41c,0x105f0,0x1c950,0x307a)
  if m[0x10580]:
   signed(0x1b438,0x105f8,0x1cbac,0x423);signed(0x1b44c,0x10600,0x1cbfc,0x73d8)
  if m[0x10583]:signed(0x1b468,0x10608,0x1cc48,0xa51f)
  signed(0x1b47c,0x10610,0x1ca44,0x2303)
  u(0x10618,2,0);u(0x1061a,1,0);u(0x1061c,1,0)
  u(0x1061b,1,call(0x1b490,inputs.flag,'debug-enabled'));u(0x10684,2,0);u(0x10686,1,0)
  status='LOCAL_RETURN';reason=None
 except Unsupported as e:status='UNSUPPORTED';reason=str(e)
 except Fatal as e:status='TARGET_FATAL';reason=str(e)
 return {'status':status,'reason':reason,'pc':hex(B+pc),'memory':bytes(m),'trace':trace,'authentic_boot':False}

def r163_adapter(result):
 return {'status':'UNSUPPORTED','requires':'source-issued complete DeviceTree/bootargs/PAC/parser state; no authenticated completion capability implemented','constructor_status':result['status']}
