"""Real object templates/locks before the same-Bus insert and UPL lifecycle."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import page_lifecycle_check as pl
from page_lifecycle_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from abort_range_check import add
from early_map_zone_check import section
from early_map_inventory_check import replay_read_proof
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

RETURN=0x110000;INIT_STACK=0x8d00000;INIT_SP=INIT_STACK+0x1f00
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in
  'stop missing width reads writes actions object size packed_head lock_state group_count'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint),('initialized',C.c_uint)]

def inputs(a,k):
 # This is the virgin earlier INPUT, not a completed insertion/UPL Bus.
 c=copy.deepcopy(load(a.results/'vm-page-lifecycle/input.json.gz'))
 c.update(name='real-object-bootstrap-tail-and-ordinary-initializer-to-page-lifecycle',admissions=[],
  parent='vm-page-lifecycle/input.json.gz virgin software component INPUT',
  ABI='actual static object-bootstrap tail and _vm_object_allocate function calls before ordinary object lock/insert/UPL',
  native_full_bootstrap=False,native_page_allocator=False,old_passed_scopes_reexecuted=0)
 # The earlier page test declared only the fields it consumed. The actual
 # object constructor requires its complete100-byte destination allocation.
 cells=memory(c['blocks']);missing=[pl.lookup.UPL_OBJECT+j for j in range(0x100)if pl.lookup.UPL_OBJECT+j not in cells]
 while missing:
  start=missing[0];n=1
  while n<len(missing)and missing[n]==start+n:n+=1
  add(c,start,n);c['admissions'].append(dict(address=hex(start),bytes=n,
   role='additional raw destination storage for actual100-byte object, CC bytes overwritten by constructor'))
  missing=missing[n:]
 def admit(addr,n,role):
  cells=memory(c['blocks']);assert not any(addr+j in cells for j in range(n)),hex(addr)
  data,proof=section(k,addr,n);add(c,addr,n)
  for j,v in enumerate(data):put(c,addr+j,v,1)
  c['admissions'].append(dict(address=hex(addr),bytes=n,data=data.hex(),role=role,source=proof))
 for addr,n,role in [
  (B+0x7014f70,0xe8,'exact compiler vm_object_template read-only bytes'),
  (B+0x700da10,8,'exact compiler rwlock type constant'),
  (B+0x79d6890,8,'explicit first-use kernel/compressor lock attribute C declarations'),
  (B+0x79d7724,4,'explicit first-use ordinary lock attribute C declaration'),
  (B+0xab410d0,0x28,'explicit first-use VM lock group C declaration, including counters'),
  (B+0xab8159c,4,'explicit zero C internal-page counter before first insertion on this software inventory'),
  (B+0xabe9940,0x400,'actual four static object destination C declarations'),
  (B+0xabe9d48,0x20,'actual cached/reaper queue destination C declarations')]:admit(addr,n,role)
 assert INIT_STACK not in memory(c['blocks']);add(c,INIT_STACK,0x2000)
 # Interior87356AC retains vm_object_bootstrap's20-byte outer frame. These
 # are ABI caller-save slots, not an allocator or helper return value.
 for addr,value in [(INIT_SP,0),(INIT_SP+8,0),(INIT_SP+0x10,0),(INIT_SP+0x18,RETURN)]:put(c,addr,value,8)
 c['bootstrap_caller_frame_ABI']=dict(sp=INIT_SP,fp=INIT_SP+0x10,saved_x19=0,saved_x20=0,saved_x29=0,saved_return=RETURN)
 c['provenance'].append('template, packed heads, lock state, reference/flags/size and four static objects now come from real target initialization; vm_pages/thread/page backing remain the inherited explicit software ABI')
 return c

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[];results={};status=0;stop=RETURN
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  assert kind==8 and word&~31==0xd538d080,(kind,pc,word)
  if 'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=8,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(pl.plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action)
 for name,entry,size,obj in [('bootstrap',B+0x87356ac,0,0),('ordinary',B+0x80e7350,0x8000,pl.lookup.UPL_OBJECT)]:
  r=Result();lib.vm_object_initialize_reference(C.byref(bus),entry,size,obj,RETURN,1,invoke,None,C.byref(r))
  results[name]=pl.serial(r);status=r.status;stop=r.stop
  if status or not r.returned:break
 else:
  r=pl.Result();xs=((U*31)*2)(*((U*31)(*x)for x in c['insert_registers']))
  fn=lib.vm_page_lifecycle_creation_reference if c.get('create_activity')else lib.vm_page_lifecycle_reference
  fn(C.byref(bus),xs,c['insert_sp'],(U*31)(*c['registers']),c['sp'],RETURN,1,invoke,None,C.byref(r))
  results['lifecycle']=pl.serial(r);status=r.status;stop=r.stop
 if status and not strict:
  r=next(reversed(results.values()));strict.append([status,r['stop'],r['missing'],r['width']])
 return dict(status=status,stop=stop,results=results,accesses=accesses,architecture_events=events,strict=strict,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--results',type=Path,default=Path('../..'))
 p.add_argument('--output',type=Path,default=Path('../../vm-object-initialized-lifecycle'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C')
 p.add_argument('--assertion-extension',action='store_true');p.add_argument('--activity-created',action='store_true');a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='actual static/ordinary VM object initialization produces template flags, packed queue heads and rwlock state consumed by existing insert and UPL code',
  expected='four initialized static objects and ordinary object lifecycle, or first genuine missing input/unsupported operation',
  excluded='native object zone creation and physical-page allocation remain outside these explicit function calls',
  old_passed_scopes_reexecuted=0,successful_callee_services=0,foreign_RAM=0))
 k=KC(a.kernel);words={};decoded={}
 for pc,h,op,args in load(a.results/'vm-page-lifecycle/source.json')['words']:
  words[pc]=bytes.fromhex(h);decoded[pc]=(op,args)
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 ranges=[(0x80e7350,0x80e74fc),(0x87356ac,0x873574c)]
 if a.assertion_extension:ranges.append((0x81006a8,0x81006c8))
 if a.activity_created:ranges.append((0x80f9d18,0x80f9d28))
 for lo,hi in ranges:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 source=out/('source-activity.json'if a.activity_created else'source-assertion.json'if a.assertion_extension else'source.json')
 if not source.exists():save(source,dict(
  words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],
  public_source='xnu10063.141.1/osfmk/vm/vm_object.c:493..582',new_initializer='80E7350..80E74FC',
  bootstrap_tail='87356AC..873574C after actual zone-create frontier',old_code_reused='vm-page-lifecycle/source.json'))
 ip=out/'internal-count-input.json.gz'
 if not ip.exists():compressed(ip,inputs(a,k))
 c=load(ip);obj=pl.lookup.UPL_OBJECT;previous=None;targets=[]
 if a.activity_created:c['create_activity']=True
 bootstrap_regs=[0]*30+[RETURN];bootstrap_regs[29]=INIT_SP+0x10
 stages=[('01-static-object-bootstrap-tail-full-storage',B+0x87356ac,bootstrap_regs,INIT_SP),
  ('02-ordinary-object-initialize-full-storage',B+0x80e7350,[0x8000,obj]+[0]*28+[RETURN],INIT_SP),
  ('03-object-lock',B+0x80e9f58,[obj]+[0]*29+[RETURN],pl.INSERT_SP),
  ('04-insert-page0',B+0x8107f68,c['insert_registers'][0],pl.INSERT_SP),
  ('05-insert-page1',B+0x8107f68,c['insert_registers'][1],pl.INSERT_SP),
  ('06-object-unlock',B+0x802e72c,[obj+8]+[0]*29+[RETURN],pl.INSERT_SP),
  ('07-UPL-cleanup',c['entry'],c['registers'],c['sp'])]
 stages=[(name+'-internal-count',entry,x,sp)for name,entry,x,sp in stages]
 if a.activity_created:
  creator=[0]*30+[RETURN];creator[19]=obj
  stages=stages[:5]+[('05b-UPL-creation-activity',B+0x80f9d18,creator,INIT_SP)]+[
   (name+'-after-activity',entry,x,sp)for name,entry,x,sp in stages[5:]]
 for name,entry,x,sp in stages:
  inp=out/(name+'-input.json.gz');tp=out/(name+'-target.json.gz')
  if not inp.exists():compressed(inp,pl.stage_input(c,previous,entry,x,sp))
  if not tp.exists():
   old=out/(name.removesuffix('-internal-count')+'-target.json.gz')
   if old.exists():
    cached=load(old);extended=load(inp);proof=replay_read_proof(extended,cached['accesses'])
    save(out/(name+'-prefix-read-proof.json'),dict(passed=True,accesses=proof,
     cached_source=old.name,old_prefix_reexecuted=0))
    if cached['status']:
     assert cached['stop']==B+0x8108348,cached['strict']
     f=cached['strict_before_frame'];assert f['pc']==cached['stop']
     extended.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
     compressed(out/(name+'-suffix-input.json.gz'),extended)
     suffix=pl.raw(extended,words,decoded);compressed(out/(name+'-suffix-target.json.gz'),suffix)
     trace=cached['trace'][:-1]+suffix['trace'];joined=dict(suffix,trace=trace,instructions=len(trace),
      accesses=cached['accesses']+suffix['accesses'],architecture_events=cached['architecture_events']+suffix['architecture_events'],
      cached_prefix=old.name,old_prefix_reexecuted=0,new_suffix_words=suffix['instructions'])
     compressed(tp,joined)
    else:
     cached=dict(cached,blocks=extended['blocks'],old_prefix_reexecuted=0);compressed(tp,cached)
   else:compressed(tp,pl.raw(load(inp),words,decoded))
  t=load(tp)
  if entry==B+0x80f9d18 and t['stop']==B+0x80f9d28:
   assert(t['status'],t['strict'],t['trace'][-1])==(4,[[4,B+0x80f9d28,B+0x80f9d28,0]],B+0x80f9d24)
   t=dict(t,status=0,strict=[],bounded_post_lock_creation_slice=True)
  if a.assertion_extension and t['stop']==B+0x81006a8:
   ep=out/(name+'-assertion-target.json.gz')
   if not ep.exists():
    f=t['frame'];assert f['pc']==B+0x81006a8 and t['trace'][-1]==B+0x81004a8
    extended=pl.stage_input(c,t,f['pc'],f['x'],f['sp'])
    compressed(out/(name+'-assertion-input.json.gz'),extended)
    suffix=pl.raw(extended,words,decoded)
    compressed(out/(name+'-assertion-suffix-target.json.gz'),suffix)
    trace=t['trace']+suffix['trace']
    compressed(ep,dict(suffix,trace=trace,instructions=len(trace),
     accesses=t['accesses']+suffix['accesses'],architecture_events=t['architecture_events']+suffix['architecture_events'],
     cached_prefix=tp.name,old_prefix_reexecuted=0,new_suffix_words=suffix['instructions']))
   t=load(ep)
  if name.startswith('07-UPL-cleanup')and t['trace'][-1]==B+0x81005a8:
   caller=int.from_bytes(bytes(memory(c['blocks'])[c['sp']+0xc8+j]for j in range(8)),'little')
   assert(t['status'],t['strict'],t['frame']['pc'],t['frame']['sp'])==(4,[[4,caller,caller,0]],caller,c['sp']+0xd0)
   t=dict(t,status=0,strict=[])
  targets.append(t);previous=t
  if t['status']:break
 if a.targets_only:print(dict(status='TARGETS_STORED',stages=len(targets),words=sum(t['instructions']for t in targets),stop=hex(targets[-1]['stop']),strict=targets[-1]['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';d=HERE.parent/'vm_upl_lifetime'
 units=['page_lifecycle','page_insert','page_lookup','abort_pages','abort_context_cleanup','abort_context','object_lock','abort_page_setup','collapse_cleanup','object_collapse','abort_cleanup','abort_return','object_unlock','abort_finish','abort_range','error_completion']
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
  str(HERE/'object_initialize.c'),*[str(d/(n+'.c'))for n in units],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_object_initialize_reference.argtypes=[C.POINTER(Bus),U,U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_page_lifecycle_reference.argtypes=[C.POINTER(Bus),C.POINTER(U*31),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(pl.Result)]
 lib.vm_page_lifecycle_creation_reference.argtypes=lib.vm_page_lifecycle_reference.argtypes
 cp=co/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c))
 g=load(cp);last=targets[-1]
 private=lambda addr:INIT_STACK<=addr<INIT_STACK+0x2000 or pl.STACK<=addr<c['sp']or 0x801000<=addr<pl.INSERT_SP
 def beats(rows):return[[mode,pc,addr+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for mode,pc,addr,n,data in rows if not private(addr)for j in range(0,n,8)]
 ga=beats(g['accesses']);ta=beats([row for t in targets for row in t['accesses']]);diff={}
 if ga!=ta:
  j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  diff=dict(index=j,C=ga[max(0,j-2):j+7],original=ta[max(0,j-2):j+7],counts=[len(ga),len(ta)])
 gm,tm=memory(g['blocks']),memory(last['blocks']);ram=[hex(addr)for addr in gm if not private(addr)and gm[addr]!=tm[addr]]
 save(co/'difference.json',dict(accesses=diff,RAM=ram[:24],C_results=g['results'],original_strict=last['strict']))
 assert not diff,diff
 assert not ram,ram[:24]
 assert(g['status'],g['stop'],g['strict'])==(last['status'],last['stop'],last['strict'])
 assert g['architecture_events']==[e for t in targets for e in t['architecture_events']]
 get=lambda addr,n:int.from_bytes(bytes(tm[addr+j]for j in range(n)),'little')
 checks=dict(status='PASS_REAL_OBJECT_INITIALIZED_LIFECYCLE'if len(targets)==len(stages) and not last['status']else'PASS_REAL_OBJECT_INITIALIZED_STRICT_BOUNDARY',new_original_words=sum(t['instructions']for t in targets),stages=len(targets),
  reads=sum(row[0]=='r'for row in ga),writes=sum(row[0]=='w'for row in ga),RAM_bytes=sum(not private(addr)for addr in gm),
  group_objects=get(B+0xab410e8,4),static_objects=[hex(B+x)for x in(0xabe9940,0xabe9a40,0xabe9b40,0xabe9c40)],
  ordinary_object=hex(obj),ordinary_size=get(obj+0x18,8),lock_state=hex(get(obj+0x10,4)),resident=get(obj+0x2c,4),
  activity=get(obj+0x78,4),creation_activity_produced=a.activity_created,
  stop=hex(last['stop']),strict=last['strict'],old_passed_scopes_reexecuted=0,successful_callee_services=0,native_full_bootstrap=False)
 save(out/'checks.json',checks)
 save(co/'checks.json',checks)
 compressed(out/'checkpoint.json.gz',dict(frame=last['frame'],blocks=last['blocks'],architecture=c['architecture'],strict=last['strict'],
  source_target=stages[len(targets)-1][0]+'-target.json.gz',origin=c['parent'],check=checks))
 print(checks)

def restore_checkpoint(directory):
 c=load(Path(directory)/'checkpoint.json.gz')
 return c,memory(c['blocks']),copy.deepcopy(c['frame']),copy.deepcopy(c['architecture'])
if __name__=='__main__':main()
