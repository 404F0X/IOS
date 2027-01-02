"""One actual startup-to-initializer experiment; missing BootArgs stays missing."""
import ast,ctypes as C,json,pathlib,importlib.util,hashlib,struct,time
from collections import deque
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from inputs import R,OUT,P,F,B,raw,image,QSORT,TRACE
spec=importlib.util.spec_from_file_location('initializer_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
abi=join.trace.qsort.bootstrap.load_abi(str(P));Frame=abi.Frame
spec=importlib.util.spec_from_file_location('initializer_runtime',F/'apfs-vnode-pagein-r77/runtime.py')
runtime=importlib.util.module_from_spec(spec);spec.loader.exec_module(runtime)
nodes=[n for n in ast.parse((F/'apfs-vnode-pagein-r77/engine.py').read_text()).body if isinstance(n,ast.ClassDef) and n.name in ('Bus','Arch')]
exec(compile(ast.Module(body=nodes,type_ignores=[]),'existing Bus/Arch','exec'))
pac=runtime.SoftwarePAC({k:hashlib.sha256(('explicit initializer test PAC '+k).encode()).digest() for k in ('ia','ib','da','db')})
target=runtime.StrictImage(raw,0x8000,image.fixups(),pac)
bus=Bus(target);bus.declare(0x30000,bytes(0x8000))
bus.log=deque(maxlen=128);bus.logical=deque(maxlen=128);bus.raw_access=deque(maxlen=128)
aligned=0
for fn in json.loads((OUT/'source-receipt.json').read_text())['functions']:
 for pc,word,*_ in fn['words']:
  pc=int(pc,16);assert bytes(target.raw_byte(pc+j) for j in range(4))==bytes.fromhex(word);aligned+=1
assert aligned==295
class ExplicitArch(Arch):
 def operation(self,pc,word,a,b):
  i=next(self.cs.disasm(word.to_bytes(4,'little'),pc))
  if i.mnemonic=='msr':
   name=i.op_str.split(', ')[0]
   if name not in ('tpidr_el1','tpidr_el0','tpidrro_el0'):raise KeyError(('unprovided MSR',name))
   self.registers[name]=a;return 0
  return super().operation(pc,word,a,b)
arch=ExplicitArch(pac,{'cntvctss_el0':0x100000})
f=Frame();f.sp=0x38000;RETURN=0x60000;f.x[30]=RETURN
def run(boundary):return join.run(bus,arch,f,boundary,artifact_root=P,qsort_root=QSORT,trace_root=TRACE,run_root=OUT)
# Reuse the already established source-publication fixture, with its explicit
# CPU-number assumption. The new experiment begins at bootstrap afterwards.
f.pc=B+0x814f998;f.x[8]=int.from_bytes(target.read(B+0x7a78db8,4),'little')
cpu_number=int(f.x[8]);assert run(B+0x814f9a4)['returned']
f.pc=B+0x814f9fc;assert run(B+0x814fa50)['returned']
def cstring(a,maximum=128):
 value=bytearray()
 for n in range(maximum):
  byte=target.read(a+n,1)
  if byte==b'\0':return value.decode()
  value.extend(byte)
 raise ValueError('bounded string did not terminate')
# The first spec address is the established previous startup result.
spec_address=B+0xab24e30
name,var_addr,var_len,is_bool,is_str=struct.unpack('<QQi??',target.read(spec_address,22))
variable_before=target.read(var_addr,var_len)
bootargs=int.from_bytes(target.read(B+0x7ad5568,8),'little')
new_reads=[];old_read=bus.read
def read(a,n):
 if B+0x8730e98<=bus.pc<B+0x8730f10 or B+0x870136c<=bus.pc<B+0x8701790:
  new_reads.append(dict(pc=hex(bus.pc),address=hex(a),width=n))
 return old_read(a,n)
bus.read=read
f.pc=B+0x8730bb0;f.x[30]=RETURN;started=time.monotonic();result=run(RETURN)
assert not result['returned'] and f.pc==B+0x87013a4,result
assert f.error==1 and f.detail==0x6c and bootargs==0,result
assert f.x[0]==0x6c and f.x[1]==name and f.x[2]==var_addr and f.x[3]==var_len and f.x[4]==0
variable_after=target.read(var_addr,var_len);assert variable_before==variable_after
output=dict(original_words_aligned=aligned,result=result,pc=hex(f.pc),sp=hex(f.sp),lr=hex(f.x[30]),error=int(f.error),fault_address=hex(f.detail),spec=dict(address=hex(spec_address),name=cstring(name),name_pointer=hex(name),var_addr=hex(var_addr),var_len=var_len,var_is_bool=is_bool,var_is_str=is_str,var_before=variable_before.hex(),var_after=variable_after.hex()),parser_abi={f'x{i}':hex(f.x[i]) for i in range(5)},bootargs_pointer=dict(address=hex(B+0x7ad5568),value=hex(bootargs),command_line_offset='0x6c',source='initial image pointer; R182 BootArgs publication not executed'),inputs=dict(stack='synthetic 30000..38000',pac='explicit SoftwarePAC test keys',clock='explicit 100000, +24/read',cpu_number_fixture=cpu_number,thread='existing R182 target publication fragments',bootargs='unprovided; missing command-line read is preserved'),new_reads=new_reads,trace_index=int.from_bytes(target.read(B+0x7a78db0,4),'little'),phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(int.from_bytes(target.read(B+0xac15b18,8),'little')),elapsed_seconds=round(time.monotonic()-started,3))
(OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps(output,indent=2))
