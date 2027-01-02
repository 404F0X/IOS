"""One new same-state continuation case; earlier cases are preparation only."""
import ast,json,time,importlib.util
from collections import Counter
from inputs import R,OUT,P,F,B,QSORT,TRACE,INITIALIZER,BOOTARGS,DT,NEXT,image
source_root=R.parent/'xnu_startup_next';tree=ast.parse((source_root/'check.py').read_text());prefix=[]
for node in tree.body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='aligned' for t in node.targets):break
 prefix.append(node)
 if isinstance(node,ast.ImportFrom) and node.module=='inputs':prefix.extend(ast.parse('R = __source_root\nOUT = __map_root').body)
else:raise RuntimeError('startup-next preparation boundary not found')
ctx=dict(__source_root=source_root,__map_root=NEXT)
exec(compile(ast.fix_missing_locations(ast.Module(body=prefix,type_ignores=[])),str(source_root/'check.py')+':preparation-only','exec'),ctx)
spec=importlib.util.spec_from_file_location('percpu_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
bus=ctx['bus'];target=ctx['target'];frame=ctx['frame'];RETURN=ctx['RETURN'];arch=ctx['ctx']['ctx']['arch']

def run():return join.run(bus,arch,frame,RETURN,artifact_root=P,qsort_root=QSORT,trace_root=TRACE,initializer_root=INITIALIZER,bootargs_root=BOOTARGS,dt_root=DT,startup_next_root=NEXT,run_root=OUT)
aligned=0
for fn in json.loads((OUT/'source-receipt.json').read_text())['functions']:
 for pc,word,*_ in fn['words']:
  pc=int(pc,16);assert bytes(target.raw_byte(pc+j) for j in range(4))==bytes.fromhex(word);aligned+=1
assert aligned==8
transactions=[];old_write=bus.write;old_read=bus.read;old_operation=arch.operation

def write(a,data):
 if B+0x872ce18<=bus.pc<B+0x872ce38:transactions.append(dict(kind='write',pc=hex(bus.pc),address=hex(a),data=bytes(data).hex()))
 return old_write(a,data)

def read(a,n):
 data=old_read(a,n)
 if B+0x872ce18<=bus.pc<B+0x872ce38:transactions.append(dict(kind='read',pc=hex(bus.pc),address=hex(a),data=data.hex()))
 return data

def operation(pc,word,a,b):
 value=old_operation(pc,word,a,b)
 if pc==B+0x872ce20:transactions.append(dict(kind='mrs',pc=hex(pc),register='tpidr_el1',value=hex(value)))
 return value
bus.write=write;bus.read=read;arch.operation=operation
started=time.monotonic();batches=[]
while True:
 result=run();batches.append(result)
 if not result['stop'] or result['stop'][0]!='handoff_budget':break
calls=ctx['ctx']['callbacks'];callback_count=sum(x['target']==hex(B+0x872ce18) for x in calls)
assert callback_count and len(transactions)==5*callback_count,(callback_count,transactions)
fixups=[]
for k in range(callback_count):
 load,mrs,cpu_pointer,cpu_number,store=transactions[5*k:5*k+5]
 assert [x['kind'] for x in (load,mrs,cpu_pointer,cpu_number,store)]==['read','mrs','read','read','write']
 assert [int(x['pc'],16)-B for x in (load,mrs,cpu_pointer,cpu_number,store)]==[0x872ce1c,0x872ce20,0x872ce24,0x872ce28,0x872ce30]
 assert int(cpu_pointer['address'],16)==int(mrs['value'],16)+0x1a0
 assert int(cpu_number['address'],16)==int.from_bytes(bytes.fromhex(cpu_pointer['data']),'little')
 assert store['address']==load['address']
 before=int.from_bytes(bytes.fromhex(load['data']),'little');cpu=int.from_bytes(bytes.fromhex(cpu_number['data']),'little',signed=True)
 after=int.from_bytes(bytes.fromhex(store['data']),'little')
 assert after==(before-(cpu<<14))&((1<<64)-1)
 fixups.append(dict(object=load['address'],thread=mrs['value'],cpu_data=cpu_number['address'],cpu_number=cpu,before=hex(before),after=hex(after)))
boundary=None
if result['stop'] and result['stop'][0]=='unimplemented_local_pc':
 lo,hi=image.bounds(frame.pc);words=image.words(lo,hi)
 (OUT/'next-boundary.asm').write_text('\n'.join(f"{w['pc']}: {w['asm']}" for w in words))
 boundary=dict(entry=hex(lo),end=hex(hi),instructions=len(words),registers={f'x{k}':hex(frame.x[k]) for k in range(8)})
cur=int.from_bytes(target.read(B+0xac15b18,8),'little')
output=dict(original_words_aligned=aligned,callback_count=callback_count,fixups=fixups,transactions=transactions,callback_counts=dict(Counter(x['target'] for x in calls)),completed_entries=(cur-(B+0xac6f258))//24,last_callbacks=calls[-6:],pc=hex(frame.pc),sp=hex(frame.sp),lr=hex(frame.x[30]),error=int(frame.error),detail=hex(frame.detail),phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(cur),next_boundary=boundary,batches=batches,elapsed_seconds=round(time.monotonic()-started,3),inputs='no new fixtures: same explicitly absent DT / empty command line / CPU number 0 / SoftwarePAC / clock; TPIDR and CpuDatap from existing target publication instructions')
(OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps({k:v for k,v in output.items() if k not in ('batches','transactions','fixups')},indent=2))
