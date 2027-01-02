"""New synthetic metadata checks only; frozen route suites are not executed."""
import pathlib,json,hashlib,os
import adapter
B=adapter.B;D=pathlib.Path(__file__).resolve().parent;IMAGE=D.parent/'sptm-interface-r26/normal-before.bin'
inputs=list(D.glob('*.py'))+[IMAGE,adapter.P/'repair-r1/route.py',adapter.P/'owner.py',adapter.P/'owner_diagnostics.py',D.parent/'sptm-exception-save-r172/save.py',D.parent/'sptm-exception-save-r172/return_prefix.py']
if hasattr(adapter,'tlbi'):inputs.append(pathlib.Path(adapter.tlbi.__file__))
(D/'checks-inputs-current.json').write_text(json.dumps({str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs},indent=2)+'\n')
class Memory:
 def __init__(self):self.data=bytearray(IMAGE.read_bytes());self.effects=[]
 def read(self,pc,a,n):
  if not B<=a<=B+len(self.data)-n:raise ValueError(('unmapped',hex(a),n))
  self.effects.append(['read',hex(pc),hex(a),n]);return bytes(self.data[a-B:a-B+n])
 def write(self,pc,a,v):
  if not B<=a<=B+len(self.data)-len(v):raise ValueError(('unmapped',hex(a),len(v)))
  self.effects.append(['write',hex(pc),hex(a),v.hex()]);self.data[a-B:a-B+len(v)]=v
 def seed(self,a,v,n=8):self.data[a-B:a-B+n]=v.to_bytes(n,'little')
 def integer(self,a,n=8):return int.from_bytes(self.data[a-B:a-B+n],'little')
 def atomic(self,pc,op,a,n,expected,desired,order):
  assert op=='CASAH' and n==2 and order=='acquire';old=self.integer(a,n);self.effects.append(['SYNTHETIC_ATOMIC',hex(pc),hex(a),old,expected,desired])
  if old==expected:self.seed(a,desired,n)
  return old
class AcquireMemory(Memory):
 def acquire_read(self,pc,a,n):self.effects.append(['SYNTHETIC_ACQUIRE',hex(pc),hex(a),n]);return self.integer(a,n)
class Arch:
 def __init__(self):self.values={'s3_6_c15_c11_1':B+0xb8000,'s3_6_c15_c8_0':1,'s3_6_c15_c10_5':0x15<<26,'s3_6_c15_c10_3':0xaabb,'sp_el0':0x12345000,'s3_6_c15_c10_6':0xfffffff017058060};self.effects=[];self.stack=[]
 def read(self,pc,name):self.effects.append(['read',hex(pc),name]);return self.values[name]
 def write(self,pc,name,v):self.effects.append(['write',hex(pc),name,hex(v)]);self.values[name]=v
 def pac(self,pc,s,op):
  self.effects.append(['SYNTHETIC_PAC',hex(pc),op])
  if op=='PACIBSP':self.stack.append((s['sp'],s['x'][30]))
  else:assert self.stack.pop()==(s['sp'],s['x'][30])
 def branch(self,pc,target,modifier,s):self.effects.append(['SYNTHETIC_AUTH',hex(pc),hex(target),modifier]);s['pc']=target
 def authenticate_call(self,pc,target,modifier,s):self.effects.append(['SYNTHETIC_AUTH',hex(pc),hex(target),modifier])
def fixture(cls=AcquireMemory):
 m=cls();a=Arch();cpu=B+0xb8410;sp=B+0xc8000;m.seed(cpu+0x18,sp);m.seed(cpu+0x10,B+0xc6000);m.seed(cpu+0x30,0);m.seed(B+0xb8438,2,1)
 s={'x':[0x11110000+j for j in range(31)],'q':[bytes([j])*16 for j in range(32)],'sp':sp,'pc':B+0x61904,'nzcv':0};s['x'][:4]=[0x200000,0x1f,0x30,0];s['x'][16]=0x100000003
 return m,a,s,adapter.Route(m,a,s)
def capture(name,m,a,s,r,out):return {'name':name,'out':out,'trace':r.trace,'memory':m.effects,'arch':a.effects,'x':list(s['x']),'q':[v.hex() for v in s['q']],'sp':s['sp'],'pc':s['pc'],'nzcv':s['nzcv']}
records=[]
observations=[]
def observe(name,m,a,s,r,out):
 item=capture(name,m,a,s,r,out);item['PTE']=hex(m.integer(B+0xbc000));observations.append(item)
 (D/'observations-current.json').write_text(json.dumps(observations,indent=2)+'\n')
 print(json.dumps({'case':name,'out':out,'PTE':item['PTE'],'last_effects':m.effects[-5:]}))
m,a,s,r=fixture(Memory);out=r.run();observe('missing-acquire',m,a,s,r,out)
assert out['pc']==B+0x869fc and out['reason']=='NEED_ACQUIRE_READ_AUTHORITY',out
assert any(t['target']==hex(B+0x86990) for t in r.trace if 'target' in t)
assert not any(e[1]==hex(B+0x86b08) for e in m.effects)
records.append(capture('actual-owner-to-metadata-missing-acquire',m,a,s,r,out))
m,a,s,r=fixture();old=m.integer(B+0xbc000);attribute=m.integer(B+0x5bb50+0x30*0x38+7,1);out=r.run()
observe('metadata-write-before-DSB',m,a,s,r,out)
assert out['pc']==B+0x86b38 and out['reason']=='NEED_ARCH_AUTHORITY barrier',out
assert any(t.get('target')==hex(B+0x86694) for t in r.trace)
assert any(e[0]=='write' and e[1]==hex(B+0x86b08) and e[2]==hex(B+0xbc000) for e in m.effects)
# Read actual metadata arguments from recorded source-issued BL target entry
# Read-only fixture row48 supplies its actual attribute byte/share0.
value=old if old&3==3 else (0x200000&0xfffffffff000)|0x603
value=(value&0xff9fffffffffff3f)|((attribute<<4)&0xc0)|((attribute&3)<<53)
if value&3==3:value=(value&~0x1c)
assert m.integer(B+0xbc000)==value,(hex(m.integer(B+0xbc000)),hex(value))
records.append(capture('actual-owner-metadata-PTE-write-before-DSB',m,a,s,r,out))
for attribute in (255,16):
 m,a,s,r=fixture();s['pc']=B+0x86990;s['x'][:4]=[0x200000,attribute,0,3];s['x'][30]=B+0x8f9e8;before=m.integer(B+0xbc000)
 # Direct caller fixture must supply the lock the actual owner acquires at
 # 8f81c; metadata checks its low bit at 869ec/869f0. Not production authority.
 lock=m.integer(B+0x594e0)+((0x200000-m.integer(B+0x5bb40))>>14)*16;m.seed(lock,1,2)
 try:r.target_calls().call(B+0x86990,m,a,s);raise AssertionError('unexpected completion')
 except adapter.base.Stop as exc:out={'pc':exc.pc,'reason':exc.why}
 observe('direct-attribute'+str(attribute),m,a,s,r,out)
 if attribute==255:assert m.integer(B+0xbc000)==0 and out['pc']==B+0x86b38
 else:assert m.integer(B+0xbc000)==before and out['pc']==B+0x94a84 and s['x'][0]==B+0xd416
 records.append(capture('direct-synthetic-metadata-attr'+str(attribute),m,a,s,r,out))
class BarrierArch(Arch):
 def barrier(self,pc,op,state):self.effects.append(['SYNTHETIC_BARRIER_OBLIGATION',hex(pc),op])
m,_,s,_=fixture();a=BarrierArch();r=adapter.Route(m,a,s);out=r.run();observe('actual-metadata-to-R180-TLBI-missing-opaque',m,a,s,r,out)
assert out['pc']==B+0x86eb0 and out['reason']=='NEED_ARCH_AUTHORITY opaque',out
assert any(t.get('target')==hex(B+0x86c4c) for t in r.trace)
records.append(capture('actual-metadata-to-R180-TLBI-missing-opaque',m,a,s,r,out))
for p in D.glob('*.py'):compile(p.read_text(),str(p),'exec')
out={'result':'PASS','new_synthetic_cases':len(records),'pid':os.getpid(),'records':records,'inputs':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}}
(D/'checks.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({'result':'PASS','new_synthetic_cases':len(records),'pid':os.getpid()}))
