"""Two bounded cases: duplicate-key sorting and genuine startup progression."""
import ast,ctypes as C,json,pathlib,importlib.util,hashlib,struct,time
from collections import Counter,deque
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from inputs import R,OUT,P,F,B,raw,image
spec=importlib.util.spec_from_file_location('qsort_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
abi=join.bootstrap.load_abi(str(P));Frame=abi.Frame
spec=importlib.util.spec_from_file_location('qsort_runtime',F/'apfs-vnode-pagein-r77/runtime.py')
runtime=importlib.util.module_from_spec(spec);spec.loader.exec_module(runtime)
nodes=[n for n in ast.parse((F/'apfs-vnode-pagein-r77/engine.py').read_text()).body if isinstance(n,ast.ClassDef) and n.name in ('Bus','Arch')]
exec(compile(ast.Module(body=nodes,type_ignores=[]),'existing Bus/Arch','exec'))
fixups=image.fixups();RETURN=0x60000
def fixture(name):
 keys={k:hashlib.sha256(('explicit qsort test PAC '+k).encode()).digest() for k in ('ia','ib','da','db')}
 pac=runtime.SoftwarePAC(keys);target=runtime.StrictImage(raw,0x8000,fixups,pac)
 bus=Bus(target);bus.declare(0x30000,bytes(0x8000))
 # Keep existing Bus transaction behavior while bounding retained diagnostics.
 bus.log=deque(maxlen=128);bus.logical=deque(maxlen=128);bus.raw_access=deque(maxlen=128)
 bus.counts=Counter();bus.order=hashlib.sha256();bus.compare_left=None
 callback_log=(OUT/(name+'-callbacks.jsonl')).open('w');bus.callback_log=callback_log
 original_read=bus.read;original_write=bus.write;original_emit=bus.emit
 def record(kind,a,data):
  bus.counts[kind]+=1;bus.order.update(kind.encode()+struct.pack('<QQI',bus.pc,a,len(data))+data)
 def read(a,n):
  data=original_read(a,n);record('read',a,data)
  if bus.pc==B+0x8730f14:bus.compare_left=(a,int.from_bytes(data,'little'))
  if bus.pc==B+0x8730f18:
   bus.counts['comparator']+=1
   callback_log.write(json.dumps(dict(index=bus.counts['comparator'],left=bus.compare_left,right=(a,int.from_bytes(data,'little'))))+'\n')
  return data
 def write(a,data):
  original_write(a,data);record('write',a,bytes(data))
 def emit(row):
  if row[0]=='event':
   bus.counts['arch_or_event']+=1
   if row[1]==B+0x84e6e78:bus.counts['qsort_return']+=1
  return original_emit(row)
 bus.read=read;bus.write=write;bus.emit=emit
 frame=Frame();frame.sp=0x38000;frame.x[30]=RETURN
 return bus,Arch(pac,{}),frame
def report(bus,frame,result,started):
 bus.callback_log.close()
 return dict(result=result,pc=hex(frame.pc),sp=hex(frame.sp),lr=hex(frame.x[30]),counts=dict(bus.counts),ordered_bus_sha256=bus.order.hexdigest(),elapsed_seconds=round(time.monotonic()-started,3))
results={}
bus,arch,f=fixture('duplicates');f.pc=B+0x84e57b0
keys=[(3,2),(1,4),(2,1),(1,4),(0,3),(3,1),(2,1),(1,0),(3,2),(0,0),(2,0),(1,4),(3,1),(2,2),(0,3),(1,0),(2,1),(3,0)]
before=[struct.pack('<IIQQ',*key,0,100+i) for i,key in enumerate(keys)]
bus.declare(0x50000,b''.join(before));f.x[0]=0x50000;f.x[1]=len(keys);f.x[2]=24
f.x[3]=arch.pac.sign(B+0x8730f10,0xe4fe,'ia')
started=time.monotonic();r=join.run(bus,arch,f,RETURN,artifact_root=P,run_root=OUT)
after=[bus.read_backing(0x50000+i*24,24) for i in range(len(keys))]
expected=[(0,0),(0,3),(0,3),(1,0),(1,0),(1,4),(1,4),(1,4),(2,0),(2,1),(2,1),(2,1),(2,2),(3,0),(3,1),(3,1),(3,2),(3,2)]
assert r['returned'] and f.pc==RETURN and f.sp==0x38000,r
assert [struct.unpack('<II',x[:8]) for x in after]==expected
assert Counter(before)==Counter(after) and bus.counts['comparator']>0
results['duplicate_key_sort']=report(bus,f,r,started)
results['duplicate_key_sort'].update(records=len(keys),keys_after=expected,payload_ids_after=[struct.unpack('<IIQQ',x)[3] for x in after])
# Enter the original bootstrap, with its actual unsorted table and pointers.
bus,arch,f=fixture('startup');f.pc=B+0x8730bb0
table=B+0xac6f258;end=B+0xac7f728;n=(end-table)//24
before=[bus.image.read(table+i*24,24) for i in range(n)]
started=time.monotonic();r=join.run(bus,arch,f,RETURN,artifact_root=P,run_root=OUT)
after=[bus.image.read(table+i*24,24) for i in range(n)]
after_keys=[struct.unpack('<II',x[:8]) for x in after]
assert Counter(before)==Counter(after)
assert all(a<=b for a,b in zip(after_keys,after_keys[1:]))
assert not r['returned'] and f.pc==B+0x841b92c,r
assert any(h['entry']==hex(B+0x8730c20) for h in r['handoffs']),r
assert bus.counts['qsort_return']>0
results['real_startup_entry']=report(bus,f,r,started)
results['real_startup_entry'].update(records=n,first_keys=after_keys[:8],last_keys=after_keys[-8:],phase=int.from_bytes(bus.image.read(B+0x7a92e04,4),'little'),cursor=hex(f.x[22]),cursor_memory=hex(int.from_bytes(bus.image.read(B+0xac15b18,8),'little')),same_record_multiset=True)
(OUT/'checks.json').write_text(json.dumps(results,indent=2));print(json.dumps(results,indent=2))
