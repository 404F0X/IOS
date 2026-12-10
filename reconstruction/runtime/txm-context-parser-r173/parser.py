"""Target-local entitlements parser. Pointers are target integers, never host calls."""
import struct,importlib.util,pathlib
B=0xfffffff017000000
class Unsupported(Exception):pass
class Trap(Exception):pass
class Invalid(Exception):pass
class Memory:
 def __init__(self,m):self.m=m
 def get(self,p,n):
  o=p-B
  if o<0 or n<0 or o+n>len(self.m):raise Unsupported('target memory range')
  return bytes(self.m[o:o+n])
 def put(self,p,b):self.get(p,len(b));self.m[p-B:p-B+len(b)]=b
 def q(self,p):return int.from_bytes(self.get(p,8),'little')
 def qs(self,p,values):self.put(p,struct.pack('<'+'Q'*len(values),*values))
 def success(self):return self.q(B+0x5c228)
 def diagnostic(self,owner):
  if self.q(owner+24):raise Unsupported('actual diagnostic callback at owner+18')
def tlv(mem,p,end,expected=None,bounded=True):
 # 2c3e8 tag then 2c304 noncanonical-length mode; caller cursor advances.
 start=p
 def byte():
  nonlocal p
  if p>=end:raise Invalid()
  v=mem.get(p,1)[0];p+=1;return v
 first=byte();tag=first&31
 if tag==31:
  tag=0
  while True:
   old=tag
   if tag>>57:raise Invalid()
   v=byte();tag=(tag<<7)|(v&127)
   if not v&128:break
  if old>>54:raise Invalid()
 tag|=(first&224)<<56
 if expected is not None and tag!=expected:raise Invalid()
 n=byte()
 if n&128:
  k=n-128
  if not 1<=k<=4:raise Invalid()
  n=int.from_bytes(bytes(byte() for _ in range(k)),'big')
 if bounded and n>end-p:raise Invalid()
 return tag,p,p+n,start

def integer(mem,p,end):
 tag,a,z,_=tlv(mem,p,end,2)
 if z-a>8:raise Invalid()
 raw=mem.get(a,z-a);return int.from_bytes(raw,'big',signed=True) if raw else 0,z

def validate(mem,p,end,expected,ordered,depth=0):
 if depth>12:raise Invalid()
 tag,a,z,_=tlv(mem,p,end)
 if z!=end:raise Invalid()
 if tag==expected:
  last=None
  while a<z:
   _,x,y,_=tlv(mem,a,z,0x2000000000000010)
   _,key,ke,_=tlv(mem,x,y,12)
   name=mem.get(key,ke-key)
   if not name or b'\0' in name:raise Invalid()
   _,_,ve,_=tlv(mem,ke,y)
   if ve!=y:raise Invalid()
   if ordered and last is not None and not last<name:raise Invalid()
   validate(mem,ke,y,expected,ordered,depth+1);last=name;a=y
 elif tag==0x2000000000000010:
  while a<z:
   _,_,y,_=tlv(mem,a,z);validate(mem,a,y,expected,ordered,depth+1);a=y
 elif tag==1:
  if z-a!=1:raise Invalid()
 elif tag==2:
  if z-a>8:raise Invalid()
 elif tag==12:
  if b'\0' in mem.get(a,z-a):raise Invalid()
 else:raise Invalid() # tag4 requires validator's false-by-default mode byte.

def parse50c70(mem,owner,begin,end):
 if end<begin:raise Trap('BRK5519 at50f28')
 context=[0,begin,end]
 def fail(addr):mem.diagnostic(owner);return B+addr,struct.pack('<3Q',*context)
 if not begin or end<=begin:return fail(0x16b18)
 if end-begin>4 and mem.get(begin,5)==b'<?xml':return fail(0x16b08)
 try:
  try:_,a,z,_=tlv(mem,begin,end,0x6000000000000010,False)
  except Invalid:
   try:tlv(mem,begin,end,0x2000000000000011,False)
   except Invalid:return fail(0x16b38)
   try:validate(mem,begin,end,0x2000000000000011,False)
   except Invalid:
    mem.diagnostic(owner);return mem.q(B+0x16c00),struct.pack('<3Q',*context)
   context[0]=1
  else:
   version,p=integer(mem,a,z)
   if version!=1:return fail(0x16b38)
   try:tlv(mem,p,z,0xa000000000000010,False)
   except Invalid:return fail(0x16b38)
   try:validate(mem,p,z,0xa000000000000010,True)
   except Invalid:
    mem.diagnostic(owner);return mem.q(B+0x16c00),struct.pack('<3Q',*context)
   context[0]=2
  return mem.success(),struct.pack('<3Q',*context)
 except Invalid:return fail(0x16b38)

def parse50f2c(mem,owner,context,out,evaluator=None):
 kind,begin,end=struct.unpack('<3Q',context)
 if not out or not kind or not begin or not end:return mem.q(B+0x16b68)
 mem.put(out,bytes(64))
 if end<begin:raise Trap('BRK5519 at51034')
 constants=0xf870 if kind==2 else 0xf860
 values=[owner,0,mem.q(B+constants),mem.q(B+constants+8),0x101 if kind==2 else 0x100,begin,end]
 mem.qs(out,values)
 if kind==2:
  if evaluator is None:raise Unsupported('UNIMPLEMENTED R174 local4e3b8; not external success')
  result=evaluator(mem,values[:6],B+0xf980)
  if len(result)!=7:raise ValueError('evaluator seven qwords')
  mem.qs(out,result)
 return mem.success()

# Derived actual260ac hook into frozen R167r2. All other services retain its stops.
r2=pathlib.Path(__file__).parent.parent/'txm-initial-state-r167/repair-r2/constructor.py'
spec=importlib.util.spec_from_file_location('r167r2',r2);base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
class Inputs(base.Inputs):
 def __init__(self,*a,evaluator=None,**kw):super().__init__(*a,**kw);self.evaluator=evaluator
 def parser(self,fn,*args):
  try:
   if fn==0x50c70:
    m,owner,begin,end=args;return parse50c70(Memory(m),owner,begin,end)
   if fn==0x50f2c:
    m,owner,context,out=args;return parse50f2c(Memory(m),owner,context,out,self.evaluator)
  except Unsupported as e:raise base.Unsupported(str(e)) from e
  return super().parser(fn,*args)
construct=base.construct
r163_adapter=base.r163_adapter
