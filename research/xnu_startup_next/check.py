"""One new boundary case, reusing the existing explicit startup preparation."""
import ast,json,time,importlib.util
from collections import Counter
from inputs import R,OUT,P,F,B,QSORT,TRACE,INITIALIZER,BOOTARGS,DT,image
source_root=R.parent/'xnu_dt_tunable';tree=ast.parse((source_root/'check.py').read_text());prefix=[]
for node in tree.body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='started' for t in node.targets):break
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='aligned' for t in node.targets):continue
 if isinstance(node,ast.For) and isinstance(node.target,ast.Name) and node.target.id=='fn':continue
 if isinstance(node,ast.Assert) and isinstance(node.test,ast.Compare) and isinstance(node.test.left,ast.Name) and node.test.left.id=='aligned':continue
 prefix.append(node)
 if isinstance(node,ast.ImportFrom) and node.module=='inputs':prefix.extend(ast.parse('R = __source_root\nOUT = __map_root').body)
else:raise RuntimeError('DT preparation boundary not found')
ctx=dict(__source_root=source_root,__map_root=DT)
exec(compile(ast.fix_missing_locations(ast.Module(body=prefix,type_ignores=[])),str(source_root/'check.py')+':preparation-only','exec'),ctx)
spec=importlib.util.spec_from_file_location('startup_next_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
bus=ctx['bus'];target=ctx['target'];frame=ctx['frame'];RETURN=ctx['RETURN']
def run():return join.run(bus,ctx['ctx']['arch'],frame,RETURN,artifact_root=P,qsort_root=QSORT,trace_root=TRACE,initializer_root=INITIALIZER,bootargs_root=BOOTARGS,dt_root=DT,run_root=OUT)
aligned=0
for fn in json.loads((OUT/'source-receipt.json').read_text())['functions']:
 for pc,word,*_ in fn['words']:
  pc=int(pc,16);assert bytes(target.raw_byte(pc+j) for j in range(4))==bytes.fromhex(word);aligned+=1
assert aligned==14
writes=[];reads=[];old_write=bus.write;old_read=bus.read
def write(a,data):
 if B+0x8730a90<=bus.pc<B+0x8730ac8:writes.append(dict(pc=hex(bus.pc),address=hex(a),data=bytes(data).hex()))
 return old_write(a,data)
def read(a,n):
 data=old_read(a,n)
 if B+0x8730a90<=bus.pc<B+0x8730ac8:reads.append(dict(pc=hex(bus.pc),address=hex(a),data=data.hex()))
 return data
bus.write=write;bus.read=read
started=time.monotonic();batches=[]
while True:
 result=run();batches.append(result)
 if not result['stop'] or result['stop'][0]!='handoff_budget':break
assert len(writes)==2 and len(reads)==1,(writes,reads)
input_value=int.from_bytes(bytes.fromhex(reads[0]['data']),'little')
derived=(input_value*0x51eb851f)>>38
assert writes==[dict(pc=hex(B+0x8730a9c),address=hex(B+0xabc80d0),data=(5000).to_bytes(4,'little').hex()),dict(pc=hex(B+0x8730ac0),address=hex(B+0xabc80d8),data=derived.to_bytes(8,'little').hex())]
boundary=None
if result['stop'] and result['stop'][0]=='unimplemented_local_pc':
 lo,hi=image.bounds(frame.pc);words=image.words(lo,hi)
 (OUT/'next-boundary.asm').write_text('\n'.join(f"{w['pc']}: {w['asm']}" for w in words))
 boundary=dict(entry=hex(lo),end=hex(hi),instructions=len(words),x0=hex(frame.x[0]),x1=hex(frame.x[1]),x2=hex(frame.x[2]),x3=hex(frame.x[3]))
calls=ctx['callbacks'];cur=int.from_bytes(target.read(B+0xac15b18,8),'little')
assert any(c['target']==hex(B+0x8730a90) for c in calls)
output=dict(original_words_aligned=aligned,initializer_reads=reads,initializer_writes=writes,input_u32=input_value,derived_u64=derived,callback_counts=dict(Counter(x['target'] for x in calls)),completed_entries=(cur-(B+0xac6f258))//24,last_callbacks=calls[-4:],pc=hex(frame.pc),sp=hex(frame.sp),lr=hex(frame.x[30]),error=int(frame.error),detail=hex(frame.detail),phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(cur),next_boundary=boundary,batches=batches,elapsed_seconds=round(time.monotonic()-started,3),inputs='existing explicitly absent DT / empty command line / CPU number / SoftwarePAC / clock fixture; no new runtime state injected')
(OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps({k:v for k,v in output.items() if k!='batches'},indent=2))
