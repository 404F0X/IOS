"""New same-Bus two-page insertion, locking and UPL cleanup lifecycle."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import page_lookup_check as lookup
from page_lookup_check import B,KC,STACK,U,Call,Bus,Invoke,Read,Write,Action,original,load,save,compressed,put,memory,zero,pack
from page_insert_check import Result as InsertResult
from object_lock_check import Result as LockResult
from object_unlock_check import UnlockResult
from abort_pages_check import Result as AbortResult
from mmu_runtime_device_chain_check import plain

RETURN=0x110000;INSERT_SP=0x801700;HASH=B+0x16700000;HASHLOCK=B+0x16710000;CPU=B+0x16720000
class Result(C.Structure):
 _fields_=[('lock',LockResult),('insert',InsertResult*2),('unlock',UnlockResult),('abort',AbortResult),('lookup',lookup.Result*2),('pending',Call)]+[(n,U)for n in 'reads writes actions stop missing width value lookup_calls'.split()]+[(n,C.c_uint)for n in 'status returned stage'.split()]
def serial(v):
 if isinstance(v,C.Array):return[serial(x)for x in v]
 if isinstance(v,C.Structure):return{k:serial(getattr(v,k))for k,*_ in v._fields_}
 return v

def fresh(parent):
 # This is the earlier documented *input* ABI, never a target's output RAM.
 c=copy.deepcopy(next(c for c in load(parent/'inputs.json.gz')if c['page_count']==2 and not c['missing_second_page']))
 c.update(name='fresh-two-page-insert-to-UPL-cleanup',boundaries=[],method_return=RETURN,insert_sp=INSERT_SP)
 obj=lookup.UPL_OBJECT;thread=c['architecture']['tpidr_el1']
 for a,n in[(obj,8),(obj+0x20,8),(obj+0x2c,4),(lookup.PAGE,0x80)]:
  for j in range(n):put(c,a+j,0,1)
 for a,v,n in[(obj,pack(obj),4),(obj+4,pack(obj),4),(obj+0x7c,0x18000,4),(obj+0xac,0x80,4),
  (thread+0x1a0,CPU,8),(thread+0x1a8,0,4),(thread+0x204,0,4)]:put(c,a,v,n)
 for index in range(2):
  # Input states: supplied busy/unusual physical page metadata and not-on-Q.
  # Ownership, offset, hashed/tabled bits and links are still virgin zero.
  put(c,lookup.PAGE+index*0x40+0x26,2,2);put(c,lookup.PAGE+index*0x40+0x2c,0x8001,4)
 for a,n in[(B+0x79d68f8,0x28),(B+0x79d88e0,8),(B+0xab81af0,8),(B+0xab9a45c,4),(HASH,0x40),(HASHLOCK,0x10),(CPU,0x50)]:zero(c,a,n)
 for a,v,n in[(B+0x79d690c,0x9e3779b1,4),(B+0x79d6904,15,4),(B+0x79d6910,HASH,8),
  (B+0x79d6918,HASHLOCK,8),(B+0x79d68f8,lookup.ARRAY,8),(B+0x79d88e0,lookup.ARRAY,8),(B+0xab81af0,lookup.ARRAY+0x90,8)]:put(c,a,v,n)
 put(c,INSERT_SP,0)
 c['insert_registers']=[]
 for index in range(2):
  x=[0]*30+[RETURN];x[:8]=[lookup.PAGE+index*0x40,obj,index*0x4000,0,0,1,0,0];c['insert_registers'].append(x)
 c['provenance']=['new same-Bus software component lifecycle, PAuth inactive/opaque return ABI and serialized single PE',
  'UPL/postallocator saved caller ABI re-declared from upl-abort-pages INPUT only; NULL allocator result is explicit',
  'fresh empty VM object/memq/hash, two unowned page records, supplied busy/queue state, explicit software thread/CPU/hash/counter inputs',
  'actual object_lock encloses both inserts; no physical-page allocation, cache/ledger/wired success or native globals supplied']
 return c

def stage_input(c,previous,entry,args,sp):
 x=copy.deepcopy(c);x.update(entry=entry,sp=sp,registers=list(args),blocks=copy.deepcopy(previous['blocks']if previous else c['blocks']))
 if previous:x.update(initial_q=previous['frame']['q'],initial_nzcv=previous['frame']['nzcv']<<28)
 return x
def raw(c,words,decoded):
 x=copy.deepcopy(c)
 for b in x['blocks']:b['data']=bytes.fromhex(b['data'])
 return original(x,words,decoded)

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=v.to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  assert kind==8 and word&~31==0xd538d080,(kind,pc,word)
  if 'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=8,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));r=out.contents;r.status=4;r.stop=p.contents.target;r.missing=r.stop
  strict.append([4,r.stop,r.stop,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result();xs=((U*31)*2)(*((U*31)(*x)for x in c['insert_registers']))
 status=lib.vm_page_lifecycle_reference(C.byref(bus),xs,c['insert_sp'],(U*31)(*c['registers']),c['sp'],RETURN,1,invoke,None,C.byref(r))
 return dict(status=status,result=serial(r),accesses=accesses,architecture_events=events,strict=strict,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def metadata(output):
 c=load(output/'input.json.gz');g=load(output/'C-target.json.gz');checks=load(output/'checks.json')
 ts=[load(output/(n+'-target.json.gz'))for n in('01-object-lock','02-insert-page0','03-insert-page1','04-object-unlock','05-UPL-cleanup')]
 obj=lookup.UPL_OBJECT;thread=c['architecture']['tpidr_el1'];initial=memory(c['blocks']);final=memory(g['blocks'])
 get=lambda m,a,n:int.from_bytes(bytes(m[a+j]for j in range(n)),'little')
 # Virgin declaration checks, then independently calculated link/hash identities.
 assert get(initial,obj+0x20,8)==get(initial,obj+0x2c,4)==0
 assert all(get(initial,lookup.PAGE+i*0x40+0x20,4)==get(initial,lookup.PAGE+i*0x40+0x28,4)==0 for i in range(2))
 owner=pack(obj);p0=pack(lookup.PAGE);p1=pack(lookup.PAGE+0x40)
 assert[get(final,obj+i*4,4)for i in range(2)]==[p0,p1]
 assert[get(final,lookup.PAGE+a,4)for a in(8,12)]==[p1,owner]
 assert[get(final,lookup.PAGE+0x40+a,4)for a in(8,12)]==[owner,p0]
 hashes=[]
 for i in range(2):
  h=(0x9e3779b1*(obj&0xffffffff)+(0x9e3779b1^i))&15
  assert get(final,HASH+h*4,4)==[p0,p1][i]
  assert get(final,lookup.PAGE+i*0x40+0x28,4)==0
  hashes.append(dict(page=hex(lookup.PAGE+i*0x40),offset=i*0x4000,hash=h,bucket=hex(HASH+h*4),packed_page=hex([p0,p1][i])))
 all_accesses=[x for t in ts for x in t['accesses']]
 changes=lambda a:[int.from_bytes(bytes.fromhex(x[4]),'little')for x in all_accesses if x[0]=='w'and x[2]==a]
 assert changes(obj+0x10)==[0x480000,0x400000,0x480000,0x400000]
 assert changes(thread+0x204)==[1,0,1,0]
 assert sum(pc==B+0x810b0b0 for pc in ts[-1]['trace'])==2
 assert get(final,lookup.BUCKETS,8)==0
 # Earlier component calls must leave the UPL caller's escaped ABI intact.
 for t in ts[:4]:
  m=memory(t['blocks']);assert all(m[a]==initial[a]for a in range(c['sp'],c['sp']+0xd0))
 result=dict(status='PASS_ACTUAL_METADATA_AND_TWO_LOCK_CYCLES',hashes=hashes,
  object_memq=[hex(get(final,obj+i*4,4))for i in range(2)],resident=get(final,obj+0x2c,4),
  rwlock_writes=[hex(v)for v in changes(obj+0x10)],thread_rwlock_count_writes=changes(thread+0x204),
  bitmap_final=0,UPL_saved_caller_preserved_during_insert=True,guest_or_C_executions=0)
 save(output/'metadata-checks.json',result);checks['metadata_checks']='metadata-checks.json';save(output/'checks.json',checks);print(result)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vm-page-lifecycle'))
 p.add_argument('--parent',type=Path,default=Path('../../upl-abort-pages'));p.add_argument('--targets-only',action='store_true');p.add_argument('--metadata-only',action='store_true',help='new lineage assertions on saved target/C only; execute no guest or C');a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 if a.metadata_only:metadata(a.output);return
 if not(a.output/'experiment.json').exists():save(a.output/'experiment.json',dict(hypothesis='real insertion writes page ownership/hash/memq/resident metadata subsequently consumed by real UPL lookup, with a release/reacquire lock lifecycle on one Bus',expected='two inserted pages are looked up and ordinary UPL state cleanup returns; exact ordered applicable RAM and architecture agree with composed independent C',old_passed_inputs_replayed=0,native_physical_pages=False))
 ip=a.output/'input.json.gz'
 if not ip.exists():compressed(ip,fresh(a.parent))
 c=load(ip);words={};decoded={}
 for parent in(a.output.parent/'vm-page-lookup',a.output.parent/'vm-page-insert'):
  for pc,h,op,args in load(parent/'source.json')['words']:
   if pc in words:assert words[pc]==bytes.fromhex(h)
   words[pc]=bytes.fromhex(h);decoded[pc]=(op,args)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',code_sources=['../vm-page-lookup/source.json','../vm-page-insert/source.json'],steps=['object_lock','insert-page0','insert-page1','object_unlock','UPL-postallocator-through-cleanup'],words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],native_page_allocator=False))
 obj=lookup.UPL_OBJECT;stages=[];prev=None
 for name,entry,x,sp in[
  ('01-object-lock',B+0x80e9f58,[obj]+[0]*29+[RETURN],INSERT_SP),
  ('02-insert-page0',B+0x8107f68,c['insert_registers'][0],INSERT_SP),
  ('03-insert-page1',B+0x8107f68,c['insert_registers'][1],INSERT_SP),
  ('04-object-unlock',B+0x802e72c,[obj+8]+[0]*29+[RETURN],INSERT_SP),
  ('05-UPL-cleanup',c['entry'],c['registers'],c['sp'])]:
  inp=a.output/(name+'-input.json.gz');target=a.output/(name+'-target.json.gz')
  if not inp.exists():compressed(inp,stage_input(c,prev,entry,x,sp))
  if not target.exists():compressed(target,raw(load(inp),words,decoded))
  t=load(target);stages.append(t);prev=t
  # Existing method ABI terminates only after RETAB restores saved caller.
  if name=='05-UPL-cleanup'and t['trace'][-1]==B+0x81005a8:
   caller=int.from_bytes(bytes(memory(c['blocks'])[c['sp']+0xc8+j]for j in range(8)),'little')
   assert(t['status'],t['strict'],t['frame']['pc'],t['frame']['sp'])==(4,[[4,caller,caller,0]],caller,c['sp']+0xd0)
   t=dict(t,status=0,strict=[]);stages[-1]=t
  if t['status']:
   save(a.output/'boundary.json',dict(stage=name,status=t['status'],stop=hex(t['stop']),strict=t['strict']));break
 if a.targets_only:print('SAVED_NEW_LIFECYCLE_STAGES',len(stages),'stop',hex(stages[-1]['stop']));return
 units=['page_lifecycle','page_insert','page_lookup','abort_pages','abort_context_cleanup','abort_context','object_lock','abort_page_setup','collapse_cleanup','object_collapse','abort_cleanup','abort_return','object_unlock','abort_finish','abort_range','error_completion']
 library=a.output/'reference.so';d=Path(__file__).parent
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(d/(n+'.c'))for n in units],'-o',str(library)],capture_output=True,text=True)
 (a.output/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(library.resolve()));lib.vm_page_lifecycle_reference.argtypes=[C.POINTER(Bus),C.POINTER(U*31),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 cp=a.output/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c))
 g=load(cp);last=stages[-1];r=g['result']
 assert(g['status'],r['stop'],g['strict'])==(last['status'],last['stop'],last['strict']),(g['status'],hex(r['stop']),g['strict'],last['strict'])
 private=lambda address:STACK<=address<c['sp'] or 0x801000<=address<INSERT_SP
 ga=[x for x in g['accesses']if not private(x[2])];ta=[x for t in stages for x in t['accesses']if not private(x[2])]
 if ga!=ta:
  i=next((i for i,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  save(a.output/'difference.json',dict(index=i,C=ga[max(0,i-3):i+6],original=ta[max(0,i-3):i+6]));raise AssertionError(('ordered accesses',i))
 gm,tm=memory(g['blocks']),memory(last['blocks']);assert all(v==tm[address]for address,v in gm.items()if not private(address)),'complete applicable RAM'
 assert g['architecture_events']==[e for t in stages for e in t['architecture_events']],'architecture'
 read=lambda m,address,n:int.from_bytes(bytes(m[address+j]for j in range(n)),'little')
 snapshots=[memory(c['blocks'])]+[memory(t['blocks'])for t in stages]
 thread=c['architecture']['tpidr_el1'];facts=[]
 for index,m in enumerate(snapshots):
  facts.append(dict(stage=['virgin','locked','page0-inserted','page1-inserted','unlocked','UPL-return'][index],lock=hex(read(m,obj+0x10,4)),thread_rwlocks=read(m,thread+0x204,4),preemption=read(m,thread+0x1a8,4),resident=read(m,obj+0x2c,4),hint=hex(read(m,obj+0x20,8)),pages=[dict(owner=hex(read(m,lookup.PAGE+i*0x40+0x20,4)),offset=read(m,lookup.PAGE+i*0x40+0x18,8),flags=hex(read(m,lookup.PAGE+i*0x40+0x2c,4)))for i in range(2)]))
 if not g['status']:
  assert r['returned']and r['lookup_calls']==2 and r['abort']['pages']==2
  assert[r['lookup'][i]['value']for i in range(2)]==[lookup.PAGE,lookup.PAGE+0x40]
  assert [f['thread_rwlocks']for f in facts]==[0,1,1,1,0,0]
  assert [f['resident']for f in facts]==[0,0,1,2,2,2]
  assert all(read(gm,lookup.PAGE+i*0x40+0x2c,4)==0xc for i in range(2))
  assert all(read(gm,lookup.PAGE+i*0x40+0x20,4)==(obj>>6)&0xffffffff for i in range(2))
  assert read(gm,thread+0x204,4)==0 and read(gm,thread+0x1a8,4)==0
 checks=dict(status='PASS_SAME_BUS_INSERT_TO_UPL_LIFECYCLE'if r['returned']else'PASS_STRICT_LIFECYCLE_BOUNDARY',new_original_words=sum(t['instructions']-(t['status']in(1,2,3))for t in stages),ordered_applicable_accesses=len(ga),applicable_RAM_bytes=sum(not private(a)for a in gm),stop=hex(r['stop']),returned=r['returned'],lookups=r['lookup_calls'],snapshots=facts,old_passed_inputs_replayed=0,successful_callee_services=0,native_page_allocation=False)
 save(a.output/'checks.json',checks);print(checks)
if __name__=='__main__':main()
