"""Small SYNTHETIC sequential algorithm fixtures, no authentic boot admission."""
import pathlib,json
from callback import *
class Fixture:
 def __init__(self):self.m={};self.writes=[];self.events=[]
 def read(self,pc,a,n):return bytes(self.m[a+i] for i in range(n))
 def write(self,pc,a,data):
  self.writes.append((pc,a,bytes(data)));self.m.update({a+i:v for i,v in enumerate(data)})
 def seed(self,a,data):self.m.update({a+i:v for i,v in enumerate(data)})
 def pac(self,*a):self.events.append(('SOFTWARE_FIXTURE_PAC',a))
 def call(self,*a):raise Unsupported(('real call required',a))
 def atomic(self,op,pc,a,v,new):
  old=self.m[a]
  if op=='CASAB':
   if old==v:self.m[a]=new
  elif op=='LDADDLB':self.m[a]=(old+v)&255
  elif op=='STLRB':self.m[a]=v
  else:raise AssertionError(op)
  return old
f=Fixture();p=B+0x90000;digest=bytes(range(20));f.seed(p,digest);f.seed(COUNTER,b'\0');f.seed(B+0x10688,b'\1');f.seed(B+0x23240,bytes(range(16)))
assert publish_digest_1c884(f,p)==0
assert [a for _,a,_ in f.writes]==[DIGEST+16,DIGEST]
assert callback_1c950(f,p)==1 and f.m[COUNTER]==0
f.seed(p,b'\xff'+digest[1:]);assert callback_1c950(f,p)==0 and f.m[COUNTER]==0
f.seed(COUNTER,b'\xfe')
try:callback_1c950(f,p)
except Unsupported:assert f.m[COUNTER]==254
else:raise AssertionError('missing fatal service')
f.seed(COUNTER,b'\0');f.seed(B+0x10688,b'\0');before=dict(f.m)
try:publish_digest_1c884(f,p)
except Unsupported:assert f.m==before
else:raise AssertionError('missing boot gate')
try:production_admission()
except Unsupported:pass
else:raise AssertionError('false admission')
D=pathlib.Path(__file__).resolve().parent
for x in (D/'callback.py',D/'checks.py',D.parents[1]/'monitors/txm-sptm-boundary-r170/return_prefix.py'):compile(x.read_text(),str(x),'exec')
out=dict(synthetic_checks=6,result='PASS',production='UNSUPPORTED',hardware_atomic_PAC='NOT_RUN',runtime_firmware='NOT_RUN')
(D/'checks.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out))
