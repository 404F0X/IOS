"""One tunable-tail continuation case with earlier checks used as setup only."""
import ast,json,time,importlib.util
from collections import Counter
from inputs import R,OUT,P,F,B,QSORT,TRACE,INITIALIZER,BOOTARGS,DT,NEXT,PERCPU,STACK,PANIC,image
source_root=R.parent/'xnu_panic_init';tree=ast.parse((source_root/'check.py').read_text());prefix=[]
for node in tree.body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='receipt' for t in node.targets):break
 prefix.append(node)
 if isinstance(node,ast.ImportFrom) and node.module=='inputs':prefix.extend(ast.parse('R = __source_root\nOUT = __map_root').body)
else:raise RuntimeError('panic_init preparation boundary not found')
ctx=dict(__source_root=source_root,__map_root=PANIC)
exec(compile(ast.fix_missing_locations(ast.Module(body=prefix,type_ignores=[])),str(source_root/'check.py')+':preparation-only','exec'),ctx)
spec=importlib.util.spec_from_file_location('tunable_tail_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
bus=ctx['bus'];target=ctx['target'];frame=ctx['frame'];RETURN=ctx['RETURN'];arch=ctx['arch']

def run():return join.run(bus,arch,frame,RETURN,artifact_root=P,qsort_root=QSORT,trace_root=TRACE,initializer_root=INITIALIZER,bootargs_root=BOOTARGS,dt_root=DT,startup_next_root=NEXT,percpu_root=PERCPU,stack_init_root=STACK,panic_init_root=PANIC,run_root=OUT)
receipt=json.loads((OUT/'source-receipt.json').read_text());aligned=0
spans=[(int(fn['entry'],16),int(fn['end'],16)) for fn in receipt['functions']]
for fn in receipt['functions']:
 for pc,word,*_ in fn['words']:
  pc=int(pc,16);assert bytes(target.raw_byte(pc+j) for j in range(4))==bytes.fromhex(word);aligned+=1
assert aligned==85
entries={lo for lo,hi in spans};returns={int(w[0],16) for fn in receipt['functions'] for w in fn['words'] if w[2]=='retab'}
parser_returns={int(w[0],16)+4 for fn in receipt['functions'] for w in fn['words'] if w[2]=='bl' and w[3]==f'#{hex(B+0x870136c)}'}
def u32(a):return int.from_bytes(target.read(B+a,4),'little')
fields={0xab2e26c:'zone_map_jetsam_limit',0x79d3a90:'zone_exhausted_timeout'}
before={name:u32(a) for a,name in fields.items()}
reads=[];writes=[];events=[];parser_calls=[];old_read=bus.read;old_write=bus.write;old_emit=bus.emit

def read(a,n):
 data=old_read(a,n)
 if any(lo<=bus.pc<hi for lo,hi in spans):reads.append(dict(pc=hex(bus.pc),address=hex(a),data=data.hex()))
 return data

def write(a,data):
 if any(lo<=bus.pc<hi for lo,hi in spans):writes.append(dict(pc=hex(bus.pc),address=hex(a),data=bytes(data).hex()))
 return old_write(a,data)

def emit(row):
 if row[0]=='event':
  if row[1] in entries:events.append(dict(kind='entry',pc=hex(row[1]),lr=hex(row[5]),sp=hex(row[6])))
  if row[1] in returns:events.append(dict(kind='return',pc=hex(row[1]),destination=hex(row[-1])))
  if row[1]==B+0x870136c and frame.x[30] in parser_returns:
   name=target.read(frame.x[1],64).split(b'\0')[0].decode()
   parser_calls.append(dict(name=name,lr=hex(frame.x[30]),registers={f'x{k}':hex(frame.x[k]) for k in range(5)}))
 return old_emit(row)
bus.read=read;bus.write=write;bus.emit=emit
started=time.monotonic();batches=[]
while True:
 result=run();batches.append(result)
 if not result['stop'] or result['stop'][0]!='handoff_budget':break
after={name:u32(a) for a,name in fields.items()}
assert before==after==dict(zone_map_jetsam_limit=95,zone_exhausted_timeout=5000),(before,after)
assert [x['name'] for x in parser_calls]==['wdt'],parser_calls
assert parser_calls[0]['registers']['x0']=='0x5006c' and parser_calls[0]['registers']['x3']=='0x4'
assert any(e.get('destination')==hex(B+0x8730cf4) for e in events),events
sfi_reads=[r for r in reads if int(r['pc'],16) in {B+p for p in (0x873091c,0x8730938,0x8730954,0x873095c,0x8730964)}]
sfi_writes=[w for w in writes if B+0xab56280<=int(w['address'],16)<B+0xab56280+17*0x60]
sfi_count=sum(e['kind']=='entry' and e['pc']==hex(B+0x873090c) for e in events)
assert sfi_count and len(sfi_reads)==len(sfi_writes)==5*sfi_count
sfi_registrations=[]
for k in range(sfi_count):
 index,old_continuation,continuation,name,ledger=sfi_reads[5*k:5*k+5]
 class_id=int.from_bytes(bytes.fromhex(index['data']),'little');base=B+0xab56280+class_id*0x60
 assert class_id<17 and int.from_bytes(bytes.fromhex(old_continuation['data']),'little')==0
 expected=[(0x8730948,base+0x24,'00000000'),(0x8730950,base+0x28,'01000000'),(0x8730958,base+0x48,continuation['data']),(0x8730960,base+0x50,name['data']),(0x8730968,base+0x58,ledger['data'])]
 assert sfi_writes[5*k:5*k+5]==[dict(pc=hex(B+pc),address=hex(a),data=data) for pc,a,data in expected]
 sfi_registrations.append(dict(class_id=class_id,registration=index['address'],state=hex(base),continuation=continuation['data'],class_name=name['data'],class_ledger_name=ledger['data']))
boundary=None
if result['stop'] and result['stop'][0]=='unimplemented_local_pc':
 lo,hi=image.bounds(frame.pc);words=image.words(lo,hi)
 (OUT/'next-boundary.asm').write_text('\n'.join(f"{w['pc']}: {w['asm']}" for w in words))
 boundary=dict(entry=hex(lo),end=hex(hi),instructions=len(words),registers={f'x{k}':hex(frame.x[k]) for k in range(8)})
state=ctx
while 'callbacks' not in state:state=state['ctx']
calls=state['callbacks'];cur=int.from_bytes(target.read(B+0xac15b18,8),'little')
output=dict(original_words_aligned=aligned,global_fields_before=before,global_fields_after=after,sfi_registrations=sfi_registrations,local_reads=reads,local_writes=writes,events=events,parser_calls=parser_calls,callback_counts=dict(Counter(x['target'] for x in calls)),completed_entries=(cur-(B+0xac6f258))//24,last_callbacks=calls[-6:],pc=hex(frame.pc),sp=hex(frame.sp),lr=hex(frame.x[30]),error=int(frame.error),detail=hex(frame.detail),phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(cur),next_boundary=boundary,batches=batches,elapsed_seconds=round(time.monotonic()-started,3),inputs='no new fixtures; existing explicit empty command line / absent DT / target-published thread/CPU and BootArgs; same image/PE state and explicit clock/PAC')
(OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps({k:v for k,v in output.items() if k not in ('batches','local_reads','local_writes')},indent=2))
