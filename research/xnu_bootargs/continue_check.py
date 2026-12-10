"""Continue one new startup case past the established first-initializer return.

Only reuse check.py's preparation prefix; its default startup check and output
writes are not executed. The existing map remains in xnu-bootargs, while all
new observations go to the caller's separate --run-root.
"""
import ast,json,time
from collections import Counter
from pathlib import Path
from inputs import R,OUT as RESULT_OUT,image,B

MAP_ROOT=R.parents[1]/'runs/xnu-bootargs'
source=(R/'check.py').read_text();tree=ast.parse(source);prefix=[]
for node in tree.body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='result' for t in node.targets):break
 # The 257-word alignment result is unchanged and reused directly.
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='aligned' for t in node.targets):continue
 if isinstance(node,ast.For) and isinstance(node.target,ast.Name) and node.target.id=='fn':continue
 if isinstance(node,ast.Assert) and isinstance(node.test,ast.Compare) and isinstance(node.test.left,ast.Name) and node.test.left.id=='aligned':continue
 prefix.append(node)
 if isinstance(node,ast.ImportFrom) and node.module=='inputs':
  prefix.extend(ast.parse('OUT = __existing_map_root').body)
else:raise RuntimeError('startup preparation boundary not found')
ctx={'__existing_map_root':MAP_ROOT}
exec(compile(ast.fix_missing_locations(ast.Module(body=prefix,type_ignores=[])),str(R/'check.py')+':preparation-only','exec'),ctx)
bus=ctx['bus'];target=ctx['target'];frame=ctx['f'];run=ctx['run'];RETURN=ctx['RETURN']
calls=[];old_emit=bus.emit
call_file=(RESULT_OUT/'initializer-calls.jsonl').open('w')
def emit(row):
 if row[0]=='event' and row[1]==B+0x8730cf0:
  cursor=int.from_bytes(target.read(B+0xac15b18,8),'little')
  entry=target.read(cursor,24)
  item=dict(index=len(calls),cursor=hex(cursor),subsystem=int.from_bytes(entry[:4],'little'),rank=int.from_bytes(entry[4:8],'little'),target=hex(row[-1]),arg=hex(int.from_bytes(entry[16:24],'little')))
  calls.append(item);call_file.write(json.dumps(item)+'\n')
 return old_emit(row)
bus.emit=emit
started=time.monotonic();batches=[]
while True:
 # No entry override: every resume uses the exact same Frame/Bus and PC.
 result=run(frame,RETURN);batches.append(result)
 if not result['stop'] or result['stop'][0]!='handoff_budget':break
call_file.close()
cursor=int.from_bytes(target.read(B+0xac15b18,8),'little')
completed=(cursor-(B+0xac6f258))//24
boundary=None
if result['stop'] and result['stop'][0]=='unimplemented_local_pc':
 lo,hi=image.bounds(frame.pc)
 words=image.words(lo,hi)
 (RESULT_OUT/'next-boundary.asm').write_text('\n'.join(f"{w['pc']}: {w['asm']}" for w in words))
 boundary=dict(pc=hex(frame.pc),entry=hex(lo),end=hex(hi),instructions=len(words),argument_x0=hex(frame.x[0]),x1=hex(frame.x[1]),x2=hex(frame.x[2]),x3=hex(frame.x[3]))
output=dict(start='8730bb0 with existing source-publication preparation',publisher=ctx['publisher_checkpoint'],elapsed_seconds=round(time.monotonic()-started,3),batches=batches,pc=hex(frame.pc),sp=hex(frame.sp),lr=hex(frame.x[30]),error=int(frame.error),detail=hex(frame.detail),phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(cursor),completed_entries=completed,callback_count=len(calls),callback_target_counts=dict(Counter(c['target'] for c in calls)),first_callbacks=calls[:3],last_callbacks=calls[-3:],trace_index=int.from_bytes(target.read(B+0x7a78db0,4),'little'),first_initializer_return_seen=any(e[1]==B+0x8730f0c and e[-1]==B+0x8730cf4 for e in ctx['returns']),next_boundary=boundary)
assert output['first_initializer_return_seen'] and completed>=1,output
(RESULT_OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps({k:v for k,v in output.items() if k!='batches'},indent=2))
