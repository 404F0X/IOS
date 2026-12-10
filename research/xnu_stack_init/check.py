"""One stack_init continuation case, with prior preparation and maps reused."""
import ast,json,time,importlib.util
from collections import Counter
from inputs import R,OUT,P,F,B,QSORT,TRACE,INITIALIZER,BOOTARGS,DT,NEXT,PERCPU,image
source_root=R.parent/'xnu_percpu';tree=ast.parse((source_root/'check.py').read_text());prefix=[]
for node in tree.body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='aligned' for t in node.targets):break
 prefix.append(node)
 if isinstance(node,ast.ImportFrom) and node.module=='inputs':prefix.extend(ast.parse('R = __source_root\nOUT = __map_root').body)
else:raise RuntimeError('percpu preparation boundary not found')
ctx=dict(__source_root=source_root,__map_root=PERCPU)
exec(compile(ast.fix_missing_locations(ast.Module(body=prefix,type_ignores=[])),str(source_root/'check.py')+':preparation-only','exec'),ctx)
spec=importlib.util.spec_from_file_location('stack_init_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
bus=ctx['bus'];target=ctx['target'];frame=ctx['frame'];RETURN=ctx['RETURN'];arch=ctx['arch']

def run():return join.run(bus,arch,frame,RETURN,artifact_root=P,qsort_root=QSORT,trace_root=TRACE,initializer_root=INITIALIZER,bootargs_root=BOOTARGS,dt_root=DT,startup_next_root=NEXT,percpu_root=PERCPU,run_root=OUT)
aligned=0
for fn in json.loads((OUT/'source-receipt.json').read_text())['functions']:
 for pc,word,*_ in fn['words']:
  pc=int(pc,16);assert bytes(target.raw_byte(pc+j) for j in range(4))==bytes.fromhex(word);aligned+=1
assert aligned==69
fields={B+0x7a8cb00:'kernel_stack_size',B+0x79d2f80:'stack_addr_mask',B+0x79d2f88:'kernel_stack_mask'}
global_writes=[];local_reads=[];call_events=[];old_write=bus.write;old_read=bus.read;old_emit=bus.emit

def write(a,data):
 if B+0x8052c14<=bus.pc<B+0x8052d28 and a in fields:
  global_writes.append(dict(pc=hex(bus.pc),address=hex(a),name=fields[a],data=bytes(data).hex()))
 return old_write(a,data)

def read(a,n):
 data=old_read(a,n)
 if B+0x8052c14<=bus.pc<B+0x8052d28:local_reads.append(dict(pc=hex(bus.pc),address=hex(a),data=data.hex()))
 return data

def emit(row):
 # Direct BL has no Bus event in the existing lifter. Observe its actual
 # callee entry before PACIBSP changes LR; the callback's RETAB has an event.
 if row[0]=='event' and row[1]==B+0x870136c and frame.x[1]==B+0x70502e9:
  call_events.append(dict(pc=hex(row[1]),destination=hex(row[1]),return_to=hex(frame.x[30]),registers={f'x{k}':hex(frame.x[k]) for k in range(5)}))
 if row[0]=='event' and row[1]==B+0x8052ce0:
  call_events.append(dict(pc=hex(row[1]),destination=hex(row[-1]),registers={f'x{k}':hex(frame.x[k]) for k in range(5)}))
 return old_emit(row)
bus.write=write;bus.read=read;bus.emit=emit
started=time.monotonic();batches=[]
while True:
 result=run();batches.append(result)
 if not result['stop'] or result['stop'][0]!='handoff_budget':break
expected=[(0x8052c38,0x7a8cb00,0x4000),(0x8052c44,0x79d2f88,0xffffffffffffc000),(0x8052cc8,0x79d2f80,0x3fff),(0x8052cd0,0x79d2f88,0xffffffffffffc000)]
assert global_writes==[dict(pc=hex(B+pc),address=hex(B+a),name=fields[B+a],data=v.to_bytes(8,'little').hex()) for pc,a,v in expected],global_writes
assert len(call_events)==2 and call_events[0]['destination']==hex(B+0x870136c) and call_events[1]['destination']==hex(B+0x8730cf4),call_events
assert call_events[0]['return_to']==hex(B+0x8052c6c),call_events
assert call_events[0]['registers']['x0']=='0x5006c' and call_events[0]['registers']['x1']==hex(B+0x70502e9)
assert target.read(B+0x70502e9,19)==b'kernel_stack_pages\0'
boundary=None
if result['stop'] and result['stop'][0]=='unimplemented_local_pc':
 lo,hi=image.bounds(frame.pc);words=image.words(lo,hi)
 (OUT/'next-boundary.asm').write_text('\n'.join(f"{w['pc']}: {w['asm']}" for w in words))
 boundary=dict(entry=hex(lo),end=hex(hi),instructions=len(words),registers={f'x{k}':hex(frame.x[k]) for k in range(8)})
calls=ctx['ctx']['ctx']['callbacks'];cur=int.from_bytes(target.read(B+0xac15b18,8),'little')
output=dict(original_words_aligned=aligned,public_symbol='stack_init',global_writes=global_writes,global_fields={name:dict(address=hex(a),value=hex(int.from_bytes(target.read(a,8),'little'))) for a,name in fields.items()},local_reads=local_reads,call_events=call_events,callback_counts=dict(Counter(x['target'] for x in calls)),completed_entries=(cur-(B+0xac6f258))//24,last_callbacks=calls[-6:],pc=hex(frame.pc),sp=hex(frame.sp),lr=hex(frame.x[30]),error=int(frame.error),detail=hex(frame.detail),phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(cur),next_boundary=boundary,batches=batches,elapsed_seconds=round(time.monotonic()-started,3),inputs='no new fixtures; existing explicit empty command line leaves kernel_stack_pages absent; same published BootArgs/DT/thread/CPU and explicit clock/PAC')
(OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps({k:v for k,v in output.items() if k not in ('batches','local_reads')},indent=2))
