"""One startup case with source-published explicit absent DT input."""
import ast,json,time,importlib.util
from collections import Counter
from inputs import R,OUT,P,F,B,BOOTARGS,QSORT,TRACE,INITIALIZER,image
source_root=R.parent/'xnu_bootargs';tree=ast.parse((source_root/'check.py').read_text());prefix=[]
for node in tree.body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='result' for t in node.targets):break
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='aligned' for t in node.targets):continue
 if isinstance(node,ast.For) and isinstance(node.target,ast.Name) and node.target.id=='fn':continue
 if isinstance(node,ast.Assert) and isinstance(node.test,ast.Compare) and isinstance(node.test.left,ast.Name) and node.test.left.id=='aligned':continue
 prefix.append(node)
 if isinstance(node,ast.ImportFrom) and node.module=='inputs':prefix.extend(ast.parse('R = __source_root\nOUT = __map_root').body)
else:raise RuntimeError('preparation boundary not found')
ctx=dict(__source_root=source_root,__map_root=BOOTARGS)
exec(compile(ast.fix_missing_locations(ast.Module(body=prefix,type_ignores=[])),str(source_root/'check.py')+':preparation-only','exec'),ctx)
spec=importlib.util.spec_from_file_location('dt_tunable_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
bus=ctx['bus'];target=ctx['target'];frame=ctx['f'];publisher=ctx['publisher'];RETURN=ctx['RETURN']
def run(f,boundary):return join.run(bus,ctx['arch'],f,boundary,artifact_root=P,qsort_root=QSORT,trace_root=TRACE,initializer_root=INITIALIZER,bootargs_root=BOOTARGS,run_root=OUT)
receipt=json.loads((OUT/'source-receipt.json').read_text());aligned=0
for fn in receipt['functions']:
 for pc,word,*_ in fn['words']:
  pc=int(pc,16);assert bytes(target.raw_byte(pc+j) for j in range(4))==bytes.fromhex(word);aligned+=1
assert aligned==94
dt_return_pcs={int(w[0],16) for fn in receipt['functions'] for w in fn['words'] if w[2]=='retab'}
platform_receipt=json.loads((F/'pe-platform-r81/source-receipt.json').read_text())
helper_rets={int(w[0],16):fn['entry'] for fn in platform_receipt['functions'] if int(fn['entry'],16) in (B+0x8700a50,B+0x8700d6c) for w in fn['words'] if w[2]=='retab'}
dt_returns=[];helper_returns=[];dt_writes=[];enabled_reads=[];callbacks=[]
old_write=bus.write;old_read=bus.read;old_emit=bus.emit
def write(a,data):
 if a in (B+0x7ad53d8,B+0x7ad53e0,B+0x7ad53e8,B+0x7ad53f0):dt_writes.append(dict(pc=hex(bus.pc),address=hex(a),data=bytes(data).hex()))
 return old_write(a,data)
def read(a,n):
 value=old_read(a,n)
 if a==B+0x7ad53f0:enabled_reads.append(dict(pc=hex(bus.pc),data=value.hex()))
 return value
def emit(row):
 if row[0]=='event':
  if row[1] in helper_rets:helper_returns.append(dict(function=helper_rets[row[1]],pc=hex(row[1]),destination=hex(row[-1])))
  if row[1] in dt_return_pcs:dt_returns.append(row)
  if row[1]==B+0x8730cf0:
   cur=int.from_bytes(target.read(B+0xac15b18,8),'little');entry=target.read(cur,24)
   callbacks.append(dict(cursor=hex(cur),target=hex(row[-1]),arg=hex(int.from_bytes(entry[16:24],'little')),subsystem=int.from_bytes(entry[:4],'little')))
 return old_emit(row)
bus.write=write;bus.read=read;bus.emit=emit
# The existing publisher checkpoint follows bootArgs storage. Continue that
# same Frame through its real DT field loads and global publications, stopping
# before pe_identify_machine. Caller BootArgs explicitly has DT base/length=0.
dt_publication=run(publisher,B+0x8702f60)
assert dt_publication['returned'] and publisher.pc==B+0x8702f60,dt_publication
assert len(dt_writes)==4 and all(int.from_bytes(bytes.fromhex(w['data']),'little')==0 for w in dt_writes)
def string(a):
 data=bytearray()
 for k in range(128):
  byte=target.read(a+k,1)
  if byte==b'\0':return data.decode()
  data.extend(byte)
 raise ValueError('unterminated bounded source string')
spec_address=B+0xab263f8;data=target.read(spec_address,45)
u64=lambda off:int.from_bytes(data[off:off+8],'little')
dt_spec=dict(address=hex(spec_address),dt_base=string(u64(0)),dt_name=string(u64(8)),chosen_override=bool(data[16]),boot_arg_name=string(u64(24)),var_addr=hex(u64(32)),var_len=int.from_bytes(data[40:44],'little'),var_is_bool=bool(data[44]))
started=time.monotonic();batches=[]
while True:
 result=run(frame,RETURN);batches.append(result)
 if not result['stop'] or result['stop'][0]!='handoff_budget':break
assert enabled_reads and helper_returns
assert any(x['target']==hex(B+0x8730d20) for x in callbacks)
assert len(dt_returns)==3,dt_returns
boundary=None
if result['stop'] and result['stop'][0]=='unimplemented_local_pc':
 lo,hi=image.bounds(frame.pc);words=image.words(lo,hi)
 (OUT/'next-boundary.asm').write_text('\n'.join(f"{w['pc']}: {w['asm']}" for w in words))
 boundary=dict(entry=hex(lo),end=hex(hi),instructions=len(words),x0=hex(frame.x[0]),x1=hex(frame.x[1]),x2=hex(frame.x[2]),x3=hex(frame.x[3]))
cur=int.from_bytes(target.read(B+0xac15b18,8),'little')
output=dict(original_words_aligned=aligned,reused_DT_implementation=str(F/'pe-platform-r81'),DT_input='explicit absent DT: BootArgs.deviceTreeP=0, deviceTreeLength=0; no archive DT used',DT_publication=dt_publication,DT_global_writes=dt_writes,first_DT_spec=dt_spec,DT_enabled_reads=enabled_reads,DT_helper_returns=helper_returns,DT_initializer_return_count=len(dt_returns),callback_counts=dict(Counter(x['target'] for x in callbacks)),last_callbacks=callbacks[-4:],completed_entries=(cur-(B+0xac6f258))//24,pc=hex(frame.pc),sp=hex(frame.sp),lr=hex(frame.x[30]),error=int(frame.error),detail=hex(frame.detail),phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(cur),batches=batches,next_boundary=boundary,elapsed_seconds=round(time.monotonic()-started,3),inputs='same explicit empty-command-line/CPU-number/software-PAC/clock fixture as prior; original publisher Frame retained')
(OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps({k:v for k,v in output.items() if k not in ('batches','DT_enabled_reads','DT_helper_returns')},indent=2))
