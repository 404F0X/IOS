"""Target early vm_map_zone producer; new ordered ancestor components only."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
for directory in ('ane_ap_notify','vm_upl_lifetime','typed_heap'):
 sys.path.insert(0,str(HERE.parent/directory))
from driver_shared_resource import B,KC,RETURN
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,put,add
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import object_lock_check as harness
from zone_submap_producer_check import blocks

INIT,ZONE,PHASE,MAP=B+0x8735094,B+0x808a2f8,B+0x8730d08,B+0x80d4ed8
ARRAY=B+0xab60f40;MAP_ZONE=ARRAY+15*0xc0
WINDOWS=((0x8735094,0x8735220),(0x808a2f8,0x808ab24),(0x802fb84,0x802fbd0),
 (0x802f57c,0x802f5d0),(0x8730d08,0x8730d0c),(0x80d4ed8,0x80d4f14),(0x8088eb0,0x8089050))
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions zone stats thread phase count used'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint),('published',C.c_uint)]

def section(k,address,n):
 from rebind_21g93 import commands
 for member in k.members.values():
  for cmd,pos,length in commands(k.raw,member['header']):
   if cmd!=0x19:continue
   count=struct.unpack_from('<I',k.raw,pos+64)[0]
   for j in range(count):
    row=struct.unpack_from('<16s16sQQIIIIIIII',k.raw,pos+72+j*80)
    start,size,offset=row[2:5];flags=row[8];zero=(flags&255)in(1,12,18)
    if start<=address and address+n<=start+size:
     data=bytes(n)if zero else k.raw[offset+address-start:offset+address-start+n]
     return data,dict(member=member['name'],segment=row[1].rstrip(b'\0').decode(),section=row[0].rstrip(b'\0').decode(),
      start=hex(start),end=hex(start+size),zero_fill=zero,file_offset=hex(offset+address-start))
 raise KeyError((hex(address),n))

def declarations(k,c):
 for address,n,role in[(B+0xabe4398,8,'all_zones_lock cold first-use C declaration'),
  (B+0xab60f06,2,'num_zones cold first-use declaration'),(B+0xabe4490,2,'num_zones_in_use cold first-use declaration'),
  (ARRAY,38*0xc0,'reserved descriptor array cold first-zone component storage')]:
  data,proof=section(k,address,n);assert proof['zero_fill']and not any(data)
  old=memory(c['blocks']);assert not any(address+j in old for j in range(n)),role
  add(c,address,n);put(c,address,0,n);c['admissions'].append(dict(address=hex(address),bytes=n,role=role,source=proof))

def initial_cases(a,k):
 # This is the already saved pre-producer input on the same CPU/thread ancestor,
 # not the later submap, expander or other Bus's successful runtime state.
 old=load(a.results/'vm-zone-submap-producer/inputs.json.gz')[0]
 c=copy.deepcopy(old);publication=load(a.results/'avd-communication-zone/thread-publication.json.gz')
 c.update(name='vm-map-init-ancestor-first-live-lock-gap',entry=INIT,architecture=copy.deepcopy(publication['registers']),
  admissions=[],profile=1,private_ranges=[[old['sp']-0x200,old['sp']]],new_input='explicit earlier vm_map_init function entry on preserved pre-zone/expander ancestor')
 c['registers'][30]=RETURN;c['parent_input']='vm-zone-submap-producer/inputs.json.gz[0] pre-producer input'
 first=copy.deepcopy(c)
 c['name']='vm-map-init-cold-C-zero-declarations-before-phase';declarations(k,c)
 return[first,c]

def original(c,words,decoded):
 text=inspect.getsource(harness.original).replace('for _ in range(500):','for _ in range(20000):')
 text=text.replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
 scope=dict(vars(harness));exec(compile(text,__file__+':original-reserved-zone','exec'),scope)
 return scope['original'](c,words,decoded)

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[]
 @Read
 def read(_,pc,address,n,out):
  if any(address+j not in cells for j in range(n)):strict.append([1,pc,address,n]);return 0
  data=bytes(cells[address+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,n,data.hex()]);return 1
 @Write
 def write(_,pc,address,n,value):
  if any(address+j not in cells for j in range(n)):strict.append([2,pc,address,n]);return 0
  data=(value&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  assert kind==8 and operand&0xffffffe0==0xd538d080
  known='tpidr_el1'in c['architecture'];event=dict(kind=kind,pc=pc,operand=operand,known=known)
  if known:event['value']=c['architecture']['tpidr_el1'];out[0]=event['value']
  else:strict.append([3,pc,operand,0])
  events.append(event);return int(known)
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_early_map_zone_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],c['profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(result=plain(r),accesses=accesses,architecture_events=events,strict=strict,calls=calls,blocks=blocks(cells))

def after(c,t,name):
 f=t['frame'];q=copy.deepcopy(c);q.update(name=name,entry=f['pc'],registers=f['x'],sp=f['sp'],
  initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=t['blocks']);return q

def run(a,k):
 out=a.output;cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in WINDOWS:
  for pc in range(B+lo,B+hi,4):
   data=k.word(pc)[0];i=next(cs.disasm(data,pc));words[pc]=data;decoded[pc]=(i.mnemonic,i.op_str)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='AB61A80 is reserved zone_array[15] itself; vm_map_init creates it before zone_submap_init; real constructor can publish self/stats on a pre-zone sameBus ancestor until actual early memory inventory',
  expected='preserve unknown lock/phase siblings; explicit first-zone declarations plus true PMAP_STEAL completion-writer ABI produce real zone, actual map-create reads it and enters real allocator',
  no_late_initialization=True,successful_callee_services=0,foreign_RAM=0,old_scopes_reexecuted=0,
  finite_phase_input='dispatcher completion side-effect ABI upto5, not completed startup records or native BootArgs'))
 if not(out/'source.json').exists():
  direct=load(out/'zone-create-direct-callers.json')
  save(out/'source.json',dict(words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],windows=WINDOWS,
   map_init=k.function(INIT,'com.apple.kernel'),zone_create=k.function(ZONE,'com.apple.kernel'),
   actual_call=next(row for row in direct if row['pc']==hex(B+0x87350c4)),
   identity='AB61A80 = zone_array AB60F40 +15*C0, target vm_map_zone struct, not a separate typed view/global pointer',
   public_sources=['vm_map.h:711','vm_map.c:1173..1201','vm_init.c:109..140','zalloc.c:9213,9434'],
   startup_order='vm_page_bootstrap -> zone_bootstrap -> vm_object_bootstrap -> vm_map_init -> kmem_init -> startup KMEM6 -> startup ZALLOC7/zone_submap_init',
   allocator_reuse='typed_heap/iomalloc_allocator.c actual zalloc_ext; no allocator or map success service'))
 ip=out/'corrected-C-declaration-inputs.json.gz'
 if not ip.exists():compressed(ip,initial_cases(a,k))
 inputs=load(ip);targets={}
 for c in inputs:
  path=out/(c['name']+'-target.json.gz')
  if not path.exists():compressed(path,original(c,words,decoded))
  targets[c['name']]=load(path)
 cold=inputs[1];prefix=targets[cold['name']]
 assert(prefix['stop'],prefix['status'])==(B+0x808a664,1)
 # Produce phase on the ordered initial ancestor before the constructor, not
 # by late initialization inside a lock/expander. Then prove cached prefix
 # independence of that new input; only new suffix words actually execute.
 writer_path=out/'pmap-steal-completion-writer-input.json.gz'
 if not writer_path.exists():
  c=copy.deepcopy(cold);c.update(name='pmap-steal-completion-writer',entry=PHASE)
  c['registers'][19]=5;c['registers'][20]=B+0x7a92000;c['registers'][30]=PHASE+4
  assert B+0x7a92e04 not in memory(c['blocks']);add(c,B+0x7a92e04,4);put(c,B+0x7a92e04,0xcccccccc,4)
  c['admissions'].append(dict(role='write-only phase destination; actual8730D08 overwrites every byte',address=hex(B+0x7a92e04),bytes=4))
  compressed(writer_path,c)
 writer=load(writer_path);path=out/'pmap-steal-completion-writer-target.json.gz'
 if not path.exists():compressed(path,original(writer,words,decoded))
 wt=load(path);inputs.append(writer);targets[writer['name']]=wt
 full_path=out/'early-map-zone-full-initial-input.json.gz'
 if not full_path.exists():
  c=copy.deepcopy(cold);c.update(name='phase-before-vm-map-init-creates-map-zone',blocks=copy.deepcopy(wt['blocks']))
  sec=B+0x79d69a8+15*4;data,proof=section(k,sec,4);assert not proof['zero_fill']
  add(c,sec,4);put(c,sec,int.from_bytes(data,'little'),4)
  c['admissions'].append(dict(address=hex(sec),bytes=4,data=data.hex(),source=proof,
   role='target compile-time security initializer for this separate first-unused-slot function ABI; native randomized policy absent'))
  compressed(full_path,c)
 full=load(full_path);path=out/'early-map-zone-published-target.json.gz'
 if not path.exists():
  cells=memory(full['blocks']);receipt=[]
  for mode,pc,address,n,data in prefix['accesses']:
   d=bytes.fromhex(data)
   if mode=='r':assert bytes(cells[address+j]for j in range(n))==d,(hex(pc),hex(address))
   else:cells.update(enumerate(d,address))
   receipt.append([mode,pc,address,n,data])
  save(out/'ordered-prefix-read-proof.json',dict(cached_parent=cold['name'],retired_words_not_reexecuted=prefix['instructions'],
   phase_writer_first=True,all_cached_read_bytes_match=True,phase_read_not_in_completed_prefix=True,
   full_old_Frame_and_stack_kept=True))
  resumed=after(full,prefix,'actual-map-zone-constructor-after-phase');resumed['blocks']=blocks(cells)
  compressed(out/'constructor-tail-input.json.gz',resumed)
  tail=original(resumed,words,decoded);compressed(out/'constructor-tail-target.json.gz',tail)
  joined=copy.deepcopy(tail);joined['initial_frame']=prefix['initial_frame'];joined['accesses']=prefix['accesses']+tail['accesses'];joined['trace']=prefix['trace'][:-1]+tail['trace']
  joined['architecture_events']=prefix['architecture_events']+tail['architecture_events'];joined['instructions']+=prefix['instructions']
  joined['strict']=tail['strict'];joined['new_suffix_words']=tail['instructions'];compressed(path,joined)
 ft=load(path)
 if ft['status']==0 and ft['stop']==B+0x808a658:
  # A preserved interior LR is not the outer function's return boundary.
  # Keep the diagnostic and continue its exact live Frame, with no replay.
  continuation=out/'constructor-second-zone-tail-target.json.gz'
  if not continuation.exists():
   c=after(full,ft,'second-zone-after-actual-unlock');c['stop_pc']=full['registers'][30]
   compressed(out/'constructor-second-zone-tail-input.json.gz',c)
   compressed(continuation,original(c,words,decoded))
  final=load(continuation);joined=copy.deepcopy(final);joined['initial_frame']=ft['initial_frame']
  for key in('accesses','trace','architecture_events'):joined[key]=ft[key]+final[key]
  joined['instructions']+=ft['instructions'];joined['new_suffix_words']=ft['new_suffix_words']+final['instructions']
  joined['raw_harness_diagnostic']='original saved interior LR sentinel stopped after second unlock; exact live Frame resumed without replay'
  complete=out/'early-map-zone-published-complete-target.json.gz'
  if not complete.exists():compressed(complete,joined)
  ft=load(complete)
 inputs.append(full);targets[full['name']]=ft
 # The produced map zone now feeds a new real map_create_options entry on this
 # exact Bus. Only a separate function stack and scalar call ABI are supplied.
 consumer_path=out/'consumer-input.json.gz'
 if not consumer_path.exists():
  c=copy.deepcopy(full);c.update(name='produced-map-zone-consumed-by-map-create',entry=MAP,blocks=copy.deepcopy(ft['blocks']))
  c['registers']=list(ft['frame']['x']);c['registers'][:4]=[0,0,0x100000,8];c['registers'][30]=RETURN
  base=0x8b00000;assert base not in memory(c['blocks']);add(c,base,0x2000);c['sp']=base+0x1f00;c['private_ranges']=[[base,c['sp']]]
  c['initial_q']=ft['frame']['q'];c['initial_nzcv']=ft['frame']['nzcv']<<28
  c['admissions'].append(dict(address=hex(base),bytes=0x2000,role='new private map-create function stack; existing paused vm_map_init stack retained'))
  c['ABI']='map_create_options(pmapNULL,min0,max100000,options8), consumes actual sameBus zone self/stats; no map result'
  compressed(consumer_path,c)
 consumer=load(consumer_path);path=out/'consumer-target.json.gz'
 if not path.exists():compressed(path,original(consumer,words,decoded))
 inputs.append(consumer);targets[consumer['name']]=load(path)
 # The established allocator prefix now invokes the real uncached lock/free
 # count path. Reuse its immutable39-word target and execute only the suffix.
 expanded=copy.deepcopy(consumer);expanded['name']='map-create-through-real-uncached-zero-inventory'
 ep=out/'consumer-uncached-target.json.gz'
 if not ep.exists():
  more=((0x8089564,0x80895dc),(0x808995c,0x8089978))
  for lo,hi in more:
   for pc in range(B+lo,B+hi,4):
    data=k.word(pc)[0];i=next(cs.disasm(data,pc));words[pc]=data;decoded[pc]=(i.mnemonic,i.op_str)
  save(out/'consumer-uncached-source.json',dict(windows=more,words=[[pc,words[pc].hex(),*decoded[pc]]for lo,hi in more for pc in range(B+lo,B+hi,4)],
   borrowed_inventory=False,new_architecture_values=0,source='same original actual map-zone/cache0 counts0, not an allocator result'))
  ct=targets[consumer['name']];c=after(consumer,ct,'actual-uncached-zero-inventory');c['stop_pc']=consumer['registers'][30]
  compressed(out/'consumer-uncached-suffix-input.json.gz',c)
  nt=original(c,words,decoded);compressed(out/'consumer-uncached-suffix-target.json.gz',nt)
  joined=copy.deepcopy(nt);joined['initial_frame']=ct['initial_frame']
  for key in('accesses','trace','architecture_events'):joined[key]=ct[key]+nt[key]
  joined['instructions']+=ct['instructions'];joined['new_suffix_words']=nt['instructions'];compressed(ep,joined)
 compressed(out/'consumer-uncached-full-input.json.gz',expanded)
 inputs.append(expanded);targets[expanded['name']]=load(ep)
 # Raw new targets are all saved before independent C compilation/execution.
 co=out/'C';co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'early_map_zone.c'),str(HERE.parent/'typed_heap/iomalloc_allocator.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_early_map_zone_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c in inputs:
  suffix='-C-pc-fixed.json.gz'if c['name']==full['name']else'-C.json.gz'
  cp=co/(c['name']+suffix)
  if not cp.exists():compressed(cp,reference(lib,c))
  got=load(cp);t=targets[c['name']];r=got['result'];private=lambda address:any(lo<=address<hi for lo,hi in c['private_ranges'])
  ga=[x for x in got['accesses']if not private(x[2])];ta=[x for x in t['accesses']if not private(x[2])];diff={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   diff=dict(index=j,C=ga[max(0,j-2):j+5],original=ta[max(0,j-2):j+5],counts=[len(ga),len(ta)])
  gm,tm=memory(got['blocks']),memory(t['blocks']);ram=[hex(a)for a,v in gm.items()if not private(a)and v!=tm[a]]
  save(co/(c['name']+'-comparison.json'),dict(access_difference=diff,RAM_difference=ram[:24],C_result=r,original_stop=hex(t['stop'])))
  assert not diff,(c['name'],diff);assert not ram,(c['name'],ram[:16])
  assert(r['status'],r['stop'])==(t['status'],t['stop']),(c['name'],r,t['status'],hex(t['stop']))
  assert got['strict']==t['strict'],(c['name'],got['strict'],t['strict'])
  assert got['architecture_events']==t['architecture_events']and not t['Device']
  if c['name']==expanded['name']:
   pending=r['pending'];actual=t['pending'][-1]
   assert(pending['pc'],pending['target'],pending['return_pc'])==(actual['pc'],actual['target'],actual['return_pc'])
   for j in range(8):
    if pending['defined_argument_mask']>>j&1:assert pending['arguments'][j]==actual['arguments'][j]
  rows.append(dict(name=c['name'],status='PASS',original_scope_words=t['instructions'],new_words=t.get('new_suffix_words',t['instructions']),
   reads=sum(x[0]=='r'for x in ga),writes=sum(x[0]=='w'for x in ga),RAM_bytes=sum(not private(a)for a in gm),
   stop=hex(r['stop']),missing=hex(r['missing']),zone=hex(r['zone']),stats=hex(r['stats']),published=bool(r['published'])))
 final=memory(ft['blocks']);assert int.from_bytes(bytes(final[MAP_ZONE+j]for j in range(8)),'little')==MAP_ZONE
 tail=targets[expanded['name']]
 checkpoint=out/'checkpoint.json.gz'
 if not checkpoint.exists():compressed(checkpoint,dict(provenance='EARLY_MAP_ZONE_EXPLICIT_ORDERED_COMPONENT_WITH_REAL_PRODUCER_AND_CONSUMER',
  frame=tail['frame'],blocks=tail['blocks'],architecture=consumer['architecture'],pending=tail['pending'],strict=tail['strict'],
  saved_actual_target='consumer-uncached-target.json.gz',retained_initializer_frame=ft['frame'],
  retained_original_caller=full['retained_caller'],ancestor_input=full['parent_input'],
  actual_map_zone=MAP_ZONE,ABI=checks_ABI(),early_inventory_pages_created=0))
 checks=dict(status='PASS_EARLY_MAP_ZONE_PRODUCER_AND_REAL_CONSUMER',rows=rows,new_original_words=sum(r['new_words']for r in rows),
  map_zone=hex(MAP_ZONE),map_zone_stats=hex(int.from_bytes(bytes(final[MAP_ZONE+8+j]for j in range(8)),'little')),
  copied_successful_zone_or_map=0,old_passed_cases_reexecuted=0,successful_callee_services=0,native_BootArgs_supplied=False,
  ordered_ancestor='same thread-publication pre-zone/expander Bus; explicit first-zone and phase-completion function ABIs')
 save(out/'checks.json',checks);print(checks)

def checks_ABI():
 return dict(first_zone_C_declarations=True,phase='real8730D08 writer with explicit upto5, full startup callbacks absent',
  security='target compile-time policy for first unused ID15 only; native randomization absent',
  CPU='same ancestor actual MSR publication; no imported CPU bank',atomic='serialized single PE, actual MAX CASA/LDADDA',
  native_BootArgs=False,native_pages_or_maps=False,no_successful_allocator_service=True)

def restore_checkpoint(directory):
 """Host-only restoration: no ancestor or guest replay, full stack retained."""
 c=load(Path(directory)/'checkpoint.json.gz')
 return c,memory(c['blocks']),copy.deepcopy(c['frame']),copy.deepcopy(c['architecture'])

def locate(k,out):
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);target=B+0x808a2f8;rows=[]
 for sec in k.members['com.apple.kernel']['code']:
  raw=k.raw[sec['file']:sec['file']+sec['bytes']]
  for j,(w,)in enumerate(struct.iter_unpack('<I',raw)):
   if w&0xfc000000!=0x94000000:continue
   pc=sec['start']+j*4;imm=w&0x3ffffff
   if imm&0x2000000:imm-=0x4000000
   if(pc+imm*4)&((1<<64)-1)!=target:continue
   f=k.function(pc,'com.apple.kernel');words=[]
   for a in range(pc-28,pc+4,4):
    data=k.word(a)[0]
    for i in cs.disasm(data,a):words.append([hex(a),data.hex(),i.mnemonic,i.op_str])
   rows.append(dict(pc=hex(pc),function=f,words=words))
 save(out/'zone-create-direct-callers.json',rows)
 print(dict(direct_callers=len(rows),map_init=[row for row in rows if row['pc']==hex(B+0x87350c4)]))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--locate',action='store_true')
 p.add_argument('--bind',action='store_true')
 p.add_argument('--output',type=Path,default=Path('../../vm-early-map-zone'))
 p.add_argument('--results',type=Path,default=Path('../..'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True);k=KC(a.kernel)
 if a.locate:return locate(k,a.output)
 if a.bind:
  cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);rows=[]
  for lo,hi in [(0x8735094,0x8735220),(0x808a2f8,0x808ab24),(0x802fb84,0x802fbd0),(0x802f57c,0x802f5d8)]:
   for pc in range(B+lo,B+hi,4):
    data=k.word(pc)[0]
    for i in cs.disasm(data,pc):rows.append([hex(pc),data.hex(),i.mnemonic,i.op_str])
  save(a.output/'producer-words.json',rows)
  (a.output/'producer.asm').write_text('\n'.join(' '.join(row)for row in rows)+'\n')
  print(dict(words=len(rows),path=str(a.output/'producer.asm')));return
 return run(a,k)
if __name__=='__main__':main()
