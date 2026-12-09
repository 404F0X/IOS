"""One source-bounded continuation case with no invented SPTM arguments."""
import ast,json,time,importlib.util
from collections import Counter
from inputs import R,OUT,P,F,B,QSORT,TRACE,INITIALIZER,BOOTARGS,DT,NEXT,PERCPU,STACK,PANIC,TAIL,image
source_root=R.parent/'xnu_tunable_tail';tree=ast.parse((source_root/'check.py').read_text());prefix=[]
for node in tree.body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='receipt' for t in node.targets):break
 prefix.append(node)
 if isinstance(node,ast.ImportFrom) and node.module=='inputs':prefix.extend(ast.parse('R = __source_root\nOUT = __map_root').body)
else:raise RuntimeError('tunable-tail preparation boundary not found')
ctx=dict(__source_root=source_root,__map_root=TAIL)
exec(compile(ast.fix_missing_locations(ast.Module(body=prefix,type_ignores=[])),str(source_root/'check.py')+':preparation-only','exec'),ctx)
spec=importlib.util.spec_from_file_location('sk_bootstrap_join',R/'adapter.py')
join=importlib.util.module_from_spec(spec);spec.loader.exec_module(join)
bus=ctx['bus'];target=ctx['target'];frame=ctx['frame'];RETURN=ctx['RETURN'];arch=ctx['arch']

def run():return join.run(bus,arch,frame,RETURN,artifact_root=P,qsort_root=QSORT,trace_root=TRACE,initializer_root=INITIALIZER,bootargs_root=BOOTARGS,dt_root=DT,startup_next_root=NEXT,percpu_root=PERCPU,stack_init_root=STACK,panic_init_root=PANIC,tunable_tail_root=TAIL,run_root=OUT)
aligned=0
for fn in json.loads((OUT/'source-receipt.json').read_text())['functions']:
 for pc,word,*_ in fn['words']:
  pc=int(pc,16);assert bytes(target.raw_byte(pc+j) for j in range(4))==bytes.fromhex(word);aligned+=1
assert aligned==9
accesses=[];writes=[];old_read=bus.read;old_write=bus.write

def read(a,n):
 row=None
 if B+0x872d318<=bus.pc<B+0x872d33c:
  row=dict(pc=hex(bus.pc),address=hex(a),width=n);accesses.append(row)
 try:data=old_read(a,n)
 except KeyError as exc:
  if row is not None:row['fault']=repr(exc.args)
  raise
 if row is not None:row['data']=data.hex()
 return data

def write(a,data):
 if B+0x872d318<=bus.pc<B+0x872d33c:writes.append(dict(pc=hex(bus.pc),address=hex(a),data=bytes(data).hex()))
 return old_write(a,data)
bus.read=read;bus.write=write
started=time.monotonic();batches=[]
while True:
 result=run();batches.append(result)
 if not result['stop'] or result['stop'][0]!='handoff_budget':break
assert frame.pc==B+0x872d324 and frame.error==1 and frame.detail==0xc0,result
assert len(accesses)==2 and accesses[0]==dict(pc=hex(B+0x872d320),address=hex(B+0x7ad54b0),width=8,data='0000000000000000'),accesses
assert accesses[1]['address']=='0xc0' and accesses[1]['width']==1 and 'fault' in accesses[1],accesses
assert not writes,writes
state=ctx
while 'callbacks' not in state:state=state['ctx']
calls=state['callbacks'];cur=int.from_bytes(target.read(B+0xac15b18,8),'little')
output=dict(original_words_aligned=aligned,public_symbol='exclaves_check_sk',accesses=accesses,writes=writes,sptm_args=dict(global_address=hex(B+0x7ad54b0),current_pointer='0x0',type='const sptm_bootstrap_args_xnu_t *',field='sk_bootstrapped',target_offset='0xc0',copy_destination=hex(B+0x79d8e68),target_size='0x188',publisher_pc=hex(B+0x814f714),source='arm_init entry X1 -> X21 at 814f6a8; no caller SPTM bootstrap argument snapshot supplied',publisher_resume='814f6f8..814f718; existing native maps reused; not executed without caller argument'),callback_counts=dict(Counter(x['target'] for x in calls)),completed_entries=(cur-(B+0xac6f258))//24,last_callbacks=calls[-4:],pc=hex(frame.pc),x8=hex(frame.x[8]),sp=hex(frame.sp),lr=hex(frame.x[30]),error=int(frame.error),detail=hex(frame.detail),phase=int.from_bytes(target.read(B+0x7a92e04,4),'little'),cursor=hex(cur),batches=batches,elapsed_seconds=round(time.monotonic()-started,3),inputs='no new fixture; existing BootArgs empty-command-line/absent-DT, published CPU/thread and clock/PAC reused; SPTM bootstrap argument object remains unprovided')
(OUT/'checks.json').write_text(json.dumps(output,indent=2));print(json.dumps({k:v for k,v in output.items() if k!='batches'},indent=2))
