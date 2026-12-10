import pathlib,json,hashlib,os
from save import *
from connection import ret
D=pathlib.Path(__file__).resolve().parent
class Memory:
 def __init__(self):self.data={};self.writes=[]
 def read(self,pc,a,n):return bytes(self.data[a+i] for i in range(n))
 def write(self,pc,a,data):self.data.update({a+i:v for i,v in enumerate(data)});self.writes.append((pc,a,bytes(data)))
 def seed(self,a,v):self.data.update({a+i:b for i,b in enumerate(v.to_bytes(8,'little'))})
class Arch:
 def __init__(self):self.values={'s3_6_c15_c11_1':B+0xb8000,'s3_6_c15_c10_5':0x15<<26,'s3_6_c15_c10_3':0xaabb,'sp_el0':0x12345000,'s3_6_c15_c10_6':0xfffffff017058060};self.log=[]
 def read(self,pc,name):return self.values[name]
 def write(self,pc,name,value):self.log.append((pc,name,value))
for depth in (0,1):
 m=Memory();a=Arch();cpu=B+0xb8410;sp=B+0xc8000
 m.seed(cpu+0x18,sp);m.seed(cpu+0x30,depth)
 s={'x':[0x11110000+j for j in range(31)],'q':[bytes([j])*16 for j in range(32)],'sp':sp,'pc':B+0x61904,'nzcv':0}
 s['x'][16]=0x100000003;original=list(s['x']);q=list(s['q'])
 result=save_61904(m,a,s);assert result['status']=='DISPATCH_READY'
 k=cpu+(0x130 if depth else 0x78)
 assert int.from_bytes(m.read(0,k+0xa8,8),'little')==a.values['s3_6_c15_c10_6']
 assert int.from_bytes(m.read(0,k+0xb0,8),'little')==0xaabb
 # Isolated consumer projection check, NOT routed end-to-end execution.
 out=ret.return_60b64(m,a,s)
 assert out['status']=='ERET_PENDING' and out['saved_return_pc']==a.values['s3_6_c15_c10_6']
 assert s['x'][:8]==original[:8] and s['x'][19:]==original[19:]
 assert all(s['q'][j][:8]==q[j][:8] for j in range(8,16))
for p in D.glob('*.py'):compile(p.read_text(),str(p),'exec')
out=dict(synthetic_save_consumer_cases=2,result='PASS',end_to_end_route='NOT_RUN',hardware='NOT_RUN',pid=os.getpid(),inputs={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [D/'save.py',D/'connection.py',D/'checks.py',ret.P] } if hasattr(ret,'P') else {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [D/'save.py',D/'connection.py',D/'checks.py']})
(D/'checks.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out))
