"""One panic_init same-state case, reusing all earlier setup and target maps."""
import ast,json,time,importlib.util,uuid
from collections import Counter
from inputs import R,OUT,P,F,B,QSORT,TRACE,INITIALIZER,BOOTARGS,DT,NEXT,PERCPU,STACK,image
source_root=R.parent/'xnu_stack_init';tree=ast.parse((source_root/'check.py').read_text());prefix=[]
for node in tree.body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='aligned' for t in node.targets):break
 prefix.append(node)
 if isinstance(node,ast.ImportFrom) and node.module=='inputs':prefix.extend(ast.parse('R = __source_root\nOUT = __map_root').body)
else:raise RuntimeError('stack_init preparation boundary not found')
ctx=dict(__source_root=source_root,__map_root=STACK)
exec(compile(ast.fix_missing_locations(ast.Module(body=prefix,type_ignores=[])),str(source_root/'check.py')+':preparation-only','exec'),ctx)
spec=importlib.util.spec_from_file_location('panic_init_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
bus=ctx['bus'];target=ctx['target'];frame=ctx['frame'];RETURN=ctx['RETURN'];arch=ctx['arch']

def run():return join.run(bus,arch,frame,RETURN,artifact_root=P,qsort_root=QSORT,trace_root=TRACE,initializer_root=INITIALIZER,bootargs_root=BOOTARGS,dt_root=DT,startup_next_root=NEXT,percpu_root=PERCPU,stack_init_root=STACK,run_root=OUT)
receipt=json.loads((OUT/'source-receipt.json').read_text());aligned=0
for fn in receipt['functions']:
 for pc,word,*_ in fn['words']:
  pc=int(pc,16);assert bytes(target.raw_byte(pc+j) for j in range(4))==bytes.fromhex(word);aligned+=1
assert aligned==124
entry_pcs={int(fn['entry'],16) for fn in receipt['functions']}
return_pcs={int(w[0],16) for fn in receipt['functions'] for w in fn['words'] if w[2]=='retab'}
fields={B+0xab56b10:'kernel_uuid',B+0xab4d390:'halt_in_debugger',B+0x7ad54bc:'panicDebugging',B+0x79c84b8:'kdp_explicitly_requested'}
global_writes=[];uuid_writes=[];local_reads=[];call_events=[];uuid_bytes=[]
old_write=bus.write;old_read=bus.read;old_emit=bus.emit

def write(a,data):
 if B+0x872ceb0<=bus.pc<B+0x872cfac and a in fields:
  global_writes.append(dict(pc=hex(bus.pc),address=hex(a),name=fields[a],data=bytes(data).hex()))
 if B+0xab9a308<=a<a+len(data)<=B+0xab9a308+37:
  uuid_writes.append(dict(pc=hex(bus.pc),address=hex(a),data=bytes(data).hex()))
 return old_write(a,data)

def read(a,n):
 data=old_read(a,n)
 if B+0x872ceb0<=bus.pc<B+0x872cfac:local_reads.append(dict(pc=hex(bus.pc),address=hex(a),data=data.hex()))
 if B+0x85cb5e0<=bus.pc<=B+0x85cb61c:uuid_bytes.append(dict(pc=hex(bus.pc),address=hex(a),data=data.hex()))
 return data

def emit(row):
 if row[0]=='event':
  if row[1] in entry_pcs:
   # Native copies its local register file to Frame only on map exit. PACIBSP
   # events carry the live LR/SP operands even for calls within this map.
   call_events.append(dict(kind='entry',pc=hex(row[1]),lr=hex(row[5]),sp=hex(row[6])))
  if row[1] in return_pcs:
   call_events.append(dict(kind='return',pc=hex(row[1]),destination=hex(row[-1])))
 return old_emit(row)
bus.write=write;bus.read=read;bus.emit=emit
started=time.monotonic();batches=[]
while True:
 result=run();batches.append(result)
 if not result['stop'] or result['stop'][0]!='handoff_budget':break
assert len(uuid_bytes)==16 and all(len(bytes.fromhex(x['data']))==1 for x in uuid_bytes),uuid_bytes
uuid_pointer=int(uuid_bytes[0]['address'],16);source_uuid=b''.join(bytes.fromhex(x['data']) for x in uuid_bytes)
assert [int(x['address'],16) for x in uuid_bytes]==list(range(uuid_pointer,uuid_pointer+16))
# Python UUID is solely the assertion oracle; all output bytes above were
# written by the real target snprintf / __doprnt / snprintf_func execution.
expected_uuid=str(uuid.UUID(bytes=source_uuid)).upper();actual_uuid=target.read(B+0xab9a308,37)
assert actual_uuid==expected_uuid.encode()+b'\0',(actual_uuid,expected_uuid)
assert len(uuid_writes)==37,uuid_writes
assert global_writes==[dict(pc=hex(B+0x872cf0c),address=hex(B+0xab56b10),name='kernel_uuid',data=uuid_pointer.to_bytes(8,'little').hex()),dict(pc=hex(B+0x872cf80),address=hex(B+0x79c84b8),name='kdp_explicitly_requested',data='00000000')],global_writes
assert [x['pc'] for x in call_events if x['kind']=='entry']==[hex(B+x) for x in (0x872ceb0,0x85cb5d0,0x8497994)],call_events
assert [(x['lr'],x['sp']) for x in call_events if x['kind']=='entry']==[(hex(B+0x8730cf4),'0x37fc0'),(hex(B+0x872cf1c),'0x37f50'),(hex(B+0x85cb654),'0x37ec0')],call_events
assert any(x.get('destination')==hex(B+0x8730cf4) for x in call_events),call_events
boundary=None
if result['stop'] and result['stop'][0]=='unimplemented_local_pc':
 lo,hi=image.bounds(frame.pc);words=image.words(lo,hi)
 (OUT/'next-boundary.asm').write_text('\n'.join(f"{w['pc']}: {w['asm']}" for w in words))
 boundary=dict(entry=hex(lo),end=hex(hi),instructions=len(words),registers={f'x{k}':hex(frame.x[k]) for k in range(8)})
state=ctx
while 'callbacks' not in state:state=state['ctx']
calls=state['callbacks'];cur=int.from_bytes(target.read(B+0xac15b18,8),'little')
output=dict(original_words_aligned=aligned,public_symbols=['panic_init','uuid_unparse_upper','snprintf'],global_writes=global_writes,kernel_uuid=dict(pointer=hex(uuid_pointer),source_hex=source_uuid.hex(),string=actual_uuid[:-1].decode(),writes=uuid_writes),local_reads=local_reads,call_events=call_events,callback_counts=dict(Counter(x['target'] for x in calls)),completed_entries=(cur-(B+0xac6f258))//24,last_callbacks=calls[-6:],pc=hex(frame.pc),sp=hex(frame.sp),lr=hex(frame.x[30]),error=int(frame.error),detail=hex(frame.detail),phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(cur),next_boundary=boundary,batches=batches,elapsed_seconds=round(time.monotonic()-started,3),inputs='no new fixtures; UUID comes from target Mach-O LC_UUID, command line remains explicitly empty; existing target image/PE-state debug_boot_arg, stack guard, published thread/CPU and clock/PAC inputs are consumed')
(OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps({k:v for k,v in output.items() if k not in ('batches','local_reads','kernel_uuid')},indent=2));print(json.dumps(dict(kernel_uuid_pointer=hex(uuid_pointer),kernel_uuid=actual_uuid[:-1].decode())))
