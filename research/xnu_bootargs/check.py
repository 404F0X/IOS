"""One source-publication/empty-command-line startup integration case."""
import ast,ctypes as C,json,pathlib,importlib.util,hashlib,struct,time
from collections import deque
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from inputs import R,OUT,P,F,B,raw,image,QSORT,TRACE,INITIALIZER
spec=importlib.util.spec_from_file_location('bootargs_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
abi=join.initializer.trace.qsort.bootstrap.load_abi(str(P));Frame=abi.Frame
spec=importlib.util.spec_from_file_location('bootargs_runtime',F/'apfs-vnode-pagein-r77/runtime.py')
runtime=importlib.util.module_from_spec(spec);spec.loader.exec_module(runtime)
nodes=[n for n in ast.parse((F/'apfs-vnode-pagein-r77/engine.py').read_text()).body if isinstance(n,ast.ClassDef) and n.name in ('Bus','Arch')]
exec(compile(ast.Module(body=nodes,type_ignores=[]),'existing Bus/Arch','exec'))
pac=runtime.SoftwarePAC({k:hashlib.sha256(('explicit bootargs test PAC '+k).encode()).digest() for k in ('ia','ib','da','db')})
target=runtime.StrictImage(raw,0x8000,image.fixups(),pac)
bus=Bus(target);bus.declare(0x30000,bytes(0x10000))
bus.log=deque(maxlen=128);bus.logical=deque(maxlen=128);bus.raw_access=deque(maxlen=128)
aligned=0
for fn in json.loads((OUT/'source-receipt.json').read_text())['functions']:
 for pc,word,*_ in fn['words']:
  pc=int(pc,16);assert bytes(target.raw_byte(pc+j) for j in range(4))==bytes.fromhex(word);aligned+=1
assert aligned==257
class ExplicitArch(Arch):
 def operation(self,pc,word,a,b):
  i=next(self.cs.disasm(word.to_bytes(4,'little'),pc))
  if i.mnemonic=='msr':
   name=i.op_str.split(', ')[0]
   if name not in ('tpidr_el1','tpidr_el0','tpidrro_el0'):raise KeyError(('unprovided MSR',name))
   self.registers[name]=a;return 0
  return super().operation(pc,word,a,b)
arch=ExplicitArch(pac,{'cntvctss_el0':0x100000});RETURN=0x60000
def run(frame,boundary):return join.run(bus,arch,frame,boundary,artifact_root=P,qsort_root=QSORT,trace_root=TRACE,initializer_root=INITIALIZER,run_root=OUT)
writes=[];returns=[];bootargs_reads=[]
old_write=bus.write;old_read=bus.read;old_emit=bus.emit
def write(a,data):
 if a==B+0x7ad5568:writes.append(dict(pc=hex(bus.pc),address=hex(a),data=bytes(data).hex()))
 return old_write(a,data)
def read(a,n):
 if 0x50000<=a<a+n<=0x50480:bootargs_reads.append(dict(pc=hex(bus.pc),address=hex(a),width=n))
 return old_read(a,n)
def emit(row):
 if row[0]=='event' and row[1] in (B+0x87013f4,B+0x8730f0c):returns.append(row)
 return old_emit(row)
bus.write=write;bus.read=read;bus.emit=emit
# Caller supplies the bytes and ABI, never an address written into PE_state.
caller_bootargs=bytes(0x480);bus.declare(0x50000,caller_bootargs)
publisher=Frame();publisher.pc=join.PUBLISHER;publisher.sp=0x40000
publisher.x[0]=0;publisher.x[1]=0x50000;publisher.x[30]=RETURN
publication=run(publisher,join.PUBLISHED_CHECKPOINT)
assert publication['returned'] and publisher.pc==join.PUBLISHED_CHECKPOINT,publication
assert writes==[dict(pc=hex(B+0x8702eb0),address=hex(B+0x7ad5568),data=(0x50000).to_bytes(8,'little').hex())],writes
assert int.from_bytes(target.read(B+0x7ad5568,8),'little')==0x50000
publisher_checkpoint=dict(pc=hex(publisher.pc),sp=hex(publisher.sp),lr=hex(publisher.x[30]),result=publication,note='paused after actual bootArgs store; PE_init_platform has not returned')
# Preserve the publisher Frame. The startup experiment uses its own caller
# Frame and the same Bus containing the source-produced global publication.
f=Frame();f.sp=0x38000;f.x[30]=RETURN
f.pc=B+0x814f998;f.x[8]=int.from_bytes(target.read(B+0x7a78db8,4),'little');cpu_number=int(f.x[8])
assert run(f,B+0x814f9a4)['returned']
f.pc=B+0x814f9fc;assert run(f,B+0x814fa50)['returned']
variable_before=target.read(B+0x79d2f68,8)
f.pc=B+0x8730bb0;f.x[30]=RETURN;started=time.monotonic()
result=run(f,B+0x8730cf4)
assert result['returned'] and f.pc==B+0x8730cf4 and f.sp==0x37fc0,result
assert any(e[1]==B+0x8730f0c and e[-1]==B+0x8730cf4 for e in returns),returns
assert any(e[1]==B+0x87013f4 and e[-1]==B+0x8730ee4 for e in returns),returns
assert bootargs_reads==[dict(pc=hex(B+0x87013a4),address='0x5006c',width=1)]
assert f.x[0]==0 and target.read(B+0x79d2f68,8)==variable_before
output=dict(original_words_aligned=aligned,publisher=publisher_checkpoint,bootargs_publication_writes=writes,bootargs_fixture=dict(address='0x50000',size=len(caller_bootargs),command_line_offset='0x6c',command_line_hex='00',other_bytes='explicit fixture zeros; no device snapshot'),inputs=dict(stack='synthetic 30000..40000, separate publisher/startup Frames',pac='explicit SoftwarePAC test keys',clock='explicit 100000, +24/read',cpu_number_fixture=cpu_number,thread='existing R182 source publication fragments'),startup_result=result,pc=hex(f.pc),sp=hex(f.sp),lr=hex(f.x[30]),parser_result=int(f.x[0]),variable_value=int.from_bytes(variable_before,'little'),bootargs_reads=bootargs_reads,real_return_events=returns,phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(int.from_bytes(target.read(B+0xac15b18,8),'little')),elapsed_seconds=round(time.monotonic()-started,3))
(OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps(output,indent=2))
