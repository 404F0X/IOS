"""Only changed dispatcher accesses: synthetic states, no native operations."""
import sys,pathlib,importlib.util,json,hashlib,os
D=pathlib.Path(__file__).resolve().parent;sys.path.insert(0,str(D.parent))
sp=importlib.util.spec_from_file_location('repaired_route',D/'route.py');r=importlib.util.module_from_spec(sp);sp.loader.exec_module(r)
B=r.B
class Missing(Exception):pass
class Memory:
 def __init__(self,log,fail=False):self.data={};self.log=log;self.fail=fail
 def seed(self,a,v,n=8):self.data.update({a+i:b for i,b in enumerate(v.to_bytes(n,'little'))})
 def read(self,pc,a,n):
  self.log.append(['read',hex(pc),hex(a),n])
  if self.fail and pc==B+0x8e9b8:raise Missing('second domain memory unavailable')
  return bytes(self.data[a+i] for i in range(n))
 def write(self,pc,a,v):self.log.append(['write',hex(pc),hex(a),v.hex()]);self.data.update({a+i:b for i,b in enumerate(v)})
class Arch:
 def __init__(self,log,second,fail=False):self.log=log;self.second=second;self.fail=fail
 def read(self,pc,name):
  self.log.append(['arch-read',hex(pc),name])
  if pc==B+0x8e9b4:
   if self.fail:raise Missing('second CPU unavailable')
   return self.second
  return 1 if name=='s3_6_c15_c8_0' else B+0xb8000
 def pac(self,pc,s,op):self.log.append(['synthetic-PAC-obligation',hex(pc),op])
 def branch(self,pc,target,modifier,s):
  self.log.append(['synthetic-auth-obligation',hex(pc),hex(target),modifier]);s['pc']=target
records=[]
for name,second,domain,afail,mfail in [('stable',B+0xb8000,1,False,False),('mutating-CPU-domain',B+0xb9000,3,False,False),('second-arch-missing',B+0xb9000,3,True,False),('second-memory-missing',B+0xb9000,3,False,True)]:
 log=[];m=Memory(log,mfail);a=Arch(log,second,afail);cpu=B+0xb8000;row=B+0x59af8+2*0x180+2*32
 m.seed(cpu+0x438,2,1);m.seed(cpu+0x410,1,1);m.seed(second+0x410,domain,1)
 m.seed(row,3,1);m.seed(row+8,B+0xdead0);m.seed(row+16,1,1);m.seed(row+24,1)
 slot=B+0x594f0+24;m.seed(slot,B+0x8efc8);m.seed(slot+8,2)
 s={'x':[0x100+j for j in range(31)],'q':[bytes(16)]*32,'sp':B+0xc8000,'pc':B+0x8e918,'nzcv':0};s['x'][0]=2;s['x'][1]=0x100000003
 rt=r.Route(m,a,s)
 try:out=rt.dispatch()
 except r.Stop as e:out={'status':'STOP','pc':hex(e.pc),'reason':e.why}
 except Missing as e:out={'status':'MISSING','reason':str(e)}
 pcs=[int(e[1],16)-B for e in log]
 assert pcs.index(0x8e99c)<pcs.index(0x8e9a0)<pcs.index(0x8e9b4)
 assert m.data[cpu+0x410]==1
 if afail or mfail:
  assert out['status']=='MISSING' and pcs[-1]==(0x8e9b4 if afail else 0x8e9b8)
  assert 0x8ea08 not in pcs and 0x8ec48 not in pcs and not rt.trace
  assert s['x'][9]==(1 if afail else second)
 else:
  assert pcs.index(0x8e9b4)<pcs.index(0x8e9b8)<pcs.index(0x8ea08)
  if name=='stable':assert out['pc']==hex(B+0x8ec5c) and rt.trace[0]['action']==hex(B+0xdead0)
  else:assert out['pc']==hex(B+0x8ebd0) and not rt.trace and s['x'][9]==3
 records.append({'name':name,'out':out,'effects':log,'computed_route':rt.trace,'x9':hex(s['x'][9]),'x12':hex(s['x'][12]),'state_byte':m.data[cpu+0x438]})
for p in D.glob('*.py'):compile(p.read_text(),str(p),'exec')
inputs=[D/'route.py',D/'checks.py',D.parent/'route.py',D.parent/'owner.py',D.parent/'owner_diagnostics.py',D.parent.parent/'sptm-exception-save-r172/save.py',D.parent.parent/'sptm-exception-save-r172/return_prefix.py']
out={'result':'PASS','synthetic_cases':len(records),'pid':os.getpid(),'records':records,'inputs':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}}
(D/'checks.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({'result':'PASS','synthetic_cases':len(records),'pid':os.getpid()}))
