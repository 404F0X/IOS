"""Finite synthetic software projections; no firmware, native or PAC execution."""
import json,hashlib,os,pathlib
import route
B=route.B;D=pathlib.Path(__file__).resolve().parent
IMAGE=D.parent/'sptm-interface-r26/normal-before.bin'
class Memory:
 def __init__(self):self.data=bytearray(IMAGE.read_bytes());self.effects=[]
 def bounds(self,a,n):
  if not B<=a<=B+len(self.data)-n:raise ValueError(('unmapped',hex(a),n))
 def read(self,pc,a,n):
  self.bounds(a,n);v=bytes(self.data[a-B:a-B+n]);self.effects.append(['read',hex(pc),hex(a),n]);return v
 def write(self,pc,a,v):
  self.bounds(a,len(v));self.data[a-B:a-B+len(v)]=v;self.effects.append(['write',hex(pc),hex(a),v.hex()])
 def seed(self,a,v,n=8):self.bounds(a,n);self.data[a-B:a-B+n]=v.to_bytes(n,'little')
 def integer(self,a,n=8):return int.from_bytes(self.data[a-B:a-B+n],'little')
class Arch:
 def __init__(self):
  self.values={'s3_6_c15_c11_1':B+0xb8000,'tpidr_el2':B+0xb8000,'s3_6_c15_c8_0':1,'s3_6_c15_c10_5':0x15<<26,'s3_6_c15_c10_3':0xaabb,'sp_el0':0x12345000,'s3_6_c15_c10_6':0xfffffff017058060};self.effects=[];self.stack=[]
 def read(self,pc,name):self.effects.append(['read',hex(pc),name]);return self.values[name]
 def write(self,pc,name,v):self.effects.append(['write',hex(pc),name,hex(v)]);self.values[name]=v
 def pac(self,pc,s,op):
  self.effects.append(['SOFTWARE_PAC_OBLIGATION',hex(pc),op,hex(s['sp']),hex(s['x'][30])])
  if op=='PACIBSP':self.stack.append((s['sp'],s['x'][30]))
  else:assert self.stack.pop()==(s['sp'],s['x'][30])
 def branch(self,pc,target,modifier,s):
  assert modifier==0xd7e1;self.effects.append(['SOFTWARE_AUTH_OBLIGATION',hex(pc),hex(target),hex(modifier)]);s['pc']=target
 def authenticate_call(self,pc,target,modifier,s):self.effects.append(['SOFTWARE_AUTH_OBLIGATION',hex(pc),hex(target),hex(modifier)])
class NoServices:
 def call(self,target,m,a,s):raise AssertionError(('unexpected target',hex(target)))
def fixture(depth):
 m=Memory();a=Arch();cpu=B+0xb8410;sp=B+0xc8000
 m.seed(cpu+0x18,sp);m.seed(cpu+0x10,B+0xc6000);m.seed(cpu+0x30,depth);m.seed(B+0xb8438,2,1)
 s={'x':[0x11110000+j for j in range(31)],'q':[bytes([j])*16 for j in range(32)],'sp':sp,'pc':B+0x61904,'nzcv':0}
 s['x'][:4]=[0x200000,0x1f,0x30,0];s['x'][16]=0x100000003
 return m,a,s,cpu
def record(name,m,a,s,r,rt):
 return {'name':name,'result':r,'pc':hex(s['pc']),'trace':rt.trace,'memory_effects':m.effects,'arch_effects':a.effects,'final_x':[hex(v) for v in s['x']],'sp':hex(s['sp']),'nzcv':s['nzcv'],'q':[v.hex() for v in s['q']]}
records=[]
for depth in (0,1):
 m,a,s,cpu=fixture(depth);rt=route.Route(m,a,s,NoServices());r=rt.run()
 assert r['pc']==B+0x8f81c and 'NEED_ATOMIC_AUTHORITY' in r['reason'],r
 frame=s['x'][0];assert m.integer(frame,2)==0 and m.integer(cpu+0x30)==depth+1
 assert m.integer(B+0xb8438,1)==3 and s['x'][8:10]==[0,1]
 assert rt.trace[0]['action']==hex(B+0x6021c) and rt.trace[1]['target']==hex(B+0x8f7a8)
 records.append(record('actual-local-owner-to-CAS-depth'+str(depth),m,a,s,r,rt))
for depth in (0,1):
 m,a,s,cpu=fixture(depth);original=list(s['x']);vectors=list(s['q'])
 # Explicit synthetic method-table substitution: actual two-word BTI/RET leaf.
 # This checks router/bank/return plumbing, never substitutes for owner success.
 m.seed(B+0x5b948,B+0x8c07c)
 domain=m.integer(B+0x59af8+2*0x180+2*32+16,1)
 permission=m.integer(B+0x594f0+24+8)>>(domain&63)
 rt=route.Route(m,a,s,NoServices());r=rt.run()
 assert r['status']=='ERET_PENDING' and r['saved_return_pc']==a.values['s3_6_c15_c10_6'],r
 assert m.integer(cpu+0x30)==depth and m.integer(B+0xb8438,1)==2
 assert s['x'][:8]==original[:8] and s['x'][19:]==original[19:]
 expected=list(original);expected[8:14]=[cpu,cpu+(0x130 if depth else 0x78),0x12345000,0xfffffff017058060,permission,B+0x594f0]
 expected[16]=B+0x8f064;expected[17]=B+0x8f008
 assert s['x']==expected,(s['x'],expected)
 assert s['sp']==B+0xc8000 and s['nzcv']==route.save.flags(depth,1)
 assert all(s['q'][j][:8]==vectors[j][:8] and s['q'][j][8:]==bytes(8) for j in range(8,16))
 assert s['q'][:8]==vectors[:8] and s['q'][16:]==vectors[16:]
 assert [t['event'] for t in rt.trace if t['kind']=='dispatch']==[2,5]
 assert [t['action'] for t in rt.trace if t['kind']=='dispatch']==[hex(B+0x6021c),hex(B+0x60b64)]
 records.append(record('SYNTHETIC-leaf-method-return-depth'+str(depth),m,a,s,r,rt))
m,a,s,cpu=fixture(0)
# Deny actual selected slot, retain preceding save/domain effects, no method call.
request=s['x'][16];slot=B+0x594f0+((request>>32)&255)*24;m.seed(slot+8,0)
rt=route.Route(m,a,s,NoServices());r=rt.run();assert r['pc']==B+0x8ebd0 and not rt.trace,r
assert m.integer(cpu+0x30)==1 and m.integer(B+0xb8438,1)==2
records.append(record('permission-denied-partial-effects',m,a,s,r,rt))
class SyntheticAtomic(Memory):
 def atomic(self,pc,op,address,width,expected,desired,order):
  assert op=='CASAH' and width==2 and order=='acquire'
  old=self.integer(address,width);self.effects.append(['SYNTHETIC_atomic',hex(pc),hex(address),width,old,expected,desired,order])
  if old==expected:self.seed(address,desired,width)
  return old
 def release_store(self,pc,address,width,value):
  self.effects.append(['SYNTHETIC_release_store',hex(pc),hex(address),width,value]);self.seed(address,value,width)
def with_atomic():
 m,a,s,cpu=fixture(0);n=SyntheticAtomic();n.data=m.data;return n,a,s,cpu
m,a,s,cpu=with_atomic();rt=route.Route(m,a,s);r=rt.run()
assert r['pc']==B+0x86990 and r['reason'].startswith('NEED_FULL_STATE_SERVICE'),r
assert rt.trace[-1]['target']==hex(B+0x86990) and m.integer(s['x'][19],2)==1
records.append(record('SYNTHETIC-atomic-real-local-owner-to-metadata-service',m,a,s,r,rt))
class SyntheticMetadataReturn:
 def call(self,target,m,a,s):
  assert target==B+0x86990
  # Explicit test-only service contract: leaves all registers unchanged and
  # returns through issued LR. This is NOT the actual 86990 state transform.
  a.effects.append(['SYNTHETIC_IDENTITY_SERVICE',hex(target)]);s['pc']=s['x'][30]
m,a,s,cpu=with_atomic();m.seed(B+0x59330,0);original=list(s['x']);rt=route.Route(m,a,s,SyntheticMetadataReturn());r=rt.run()
assert r['status']=='ERET_PENDING',r
frame=m.integer(B+0x594e0)+((original[0]-m.integer(B+0x5bb40))>>14)*16
assert m.integer(frame,2)==0 and m.integer(frame+2,1)==0x30
assert s['x'][19:]==original[19:] and m.integer(cpu+0x30)==0
assert any(e[0]=='SYNTHETIC_release_store' for e in m.effects)
records.append(record('SYNTHETIC-metadata-return-owner-cleanup-to-return',m,a,s,r,rt))
m,a,s,cpu=with_atomic();frame=m.integer(B+0x594e0)+((s['x'][0]-m.integer(B+0x5bb40))>>14)*16;m.seed(frame,1,2)
rt=route.Route(m,a,s);r=rt.run();assert r['pc']==B+0x94a64,r
assert s['x'][0]==0x2f and m.integer(frame,2)==1
assert not any(e[0]=='SYNTHETIC_release_store' for e in m.effects)
records.append(record('SYNTHETIC-busy-CAS-cold-diagnostic',m,a,s,r,rt))
try:route.production_admission();raise AssertionError('production accepted')
except RuntimeError:pass
for p in D.glob('*.py'):compile(p.read_text(),str(p),'exec')
inputs=[D/'route.py',D/'owner.py',D/'owner_diagnostics.py',D/'checks.py',IMAGE,D.parent/'sptm-exception-save-r172/save.py',D.parent/'sptm-exception-save-r172/return_prefix.py']
result={'result':'PASS','cases':len(records),'input_profile':'SYNTHETIC_SOFTWARE_STATE','hardware':'NOT_RUN','pid':os.getpid(),'records':records,'inputs':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}}
(D/'checks.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k not in ('records','inputs')}))
