"""New pre-zone inventory producer and strict real early-cram continuation."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
for d in ('ane_ap_notify','vm_upl_lifetime','typed_heap'):sys.path.insert(0,str(HERE.parent/d))
from driver_shared_resource import B,KC,RETURN
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,add,put
from zone_submap_producer_check import blocks
from early_map_zone_check import section
import object_lock_check as harness
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

STEAL,CRAM=B+0x873539c,B+0x8731890
MAP_ZONE=B+0xab61a80
WINDOWS=((0x873539c,0x8735454),(0x8087cfc,0x8087e00),
 (0x8731890,0x8731918),(0x7fc0c00,0x7fc0c80))
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in
  'value stop missing width reads writes actions map_data map_size entry_data entry_size holes_data holes_size metadata bits_base zone pages'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint)]

def original(c,words,decoded):
 # Existing strict sparse-memory/LSE oracle. New DC ZVA cannot borrow the
 # simulator's implicit EL1/DCZID defaults: stop before retiring that word.
 text=inspect.getsource(harness.original).replace('for _ in range(500):','for _ in range(20000):')
 text=text.replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
 text=text.replace("elif op=='paciza':", "elif op=='dc' and args.startswith('zva'):\n            status=3;missing=word;break\n        elif op=='paciza':")
 ns=dict(vars(harness));exec(compile(text,__file__+':strict-ZVA-oracle','exec'),ns)
 return ns['original'](c,words,decoded)

def declare(k,c,a,n,role,source_bytes=True):
 cells=memory(c['blocks']);assert all(a+j not in cells for j in range(n)),(hex(a),n)
 data,proof=section(k,a,n)
 # Explicit first-use C/file declarations, not a live loader/BootArgs receipt.
 # Write-only destinations have no supplied values; actual STR overwrites them.
 data=data if source_bytes else bytes([0xcc])*n
 if source_bytes:assert not any(data),(hex(a),'expected actual zero C declaration')
 add(c,a,n);put(c,a,int.from_bytes(data,'little'),n)
 c['admissions'].append(dict(address=hex(a),bytes=n,role=role,source=proof,
  declaration='explicit cold C initialization function input'if source_bytes else'write-only destination, overwritten by actual producer'))

def bind(a,k):
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in WINDOWS:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 path=a.output/'source.json'
 if not path.exists():
  table=load(a.results/'typed-startup-cursor/table-format8.json.gz')
  rows=[r for r in table if r['format8'].get('target')==STEAL]
  decl=(a.results/'typed-startup-cursor/input-table.bin').read_bytes();records=[]
  for row in rows:
   addr=int(row['field'],16)-8;sub,rank=struct.unpack_from('<II',decl,addr-(B+0xac6f258))
   records.append(dict(address=hex(addr),subsystem=sub,rank=rank,callback=row['format8']))
  assert len(records)==1 and records[0]['subsystem']==5,records
  save(path,dict(kernel=str(a.kernel),windows=WINDOWS,functions=[k.function(p,'com.apple.kernel')for p in(STEAL,CRAM,B+0x8087cfc)],
   startup_records=records,public_sources=['vm_map.c:1273..1323','zalloc.c:1906..1926,4078..4095,10510..10546'],
   words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],
   target_static_early_pages=hex(B+0xac28000),target_sizes=[0x4000]*3,
   first_actual_architecture_dependency=dict(pc=hex(B+0x7fc0c48),word='d50b7423',operation='DC ZVA X3',CPU_geometry_supplied=False)))
 return words,decoded

def producer_input(a,k):
 c=copy.deepcopy(load(a.parent/'corrected-C-declaration-inputs.json.gz')[1])
 c.update(name='actual-pmap-steal-static-inventory',entry=STEAL,private_ranges=[[c['sp']-0x80,c['sp']]],
  ordered_ancestor='same pre-zone/pre-expander CPU and thread; PMAP_STEAL callback precedes phase-completion writer and constructors',
  inherited_ancestor=str(a.parent/'corrected-C-declaration-inputs.json.gz[1]'),inherited_passed_words_reexecuted=0)
 c['registers'][30]=RETURN
 for addr,n,role,zero in[(B+0xac68d88,48,'early map/entry/hole pointers and sizes destinations',False),
  (B+0x79d3ab0,16,'zone_info early range destination',False),
  (B+0x79d3ae0,16,'zone_info bits range destination',False),
  (B+0x79d3b18,8,'zone_info metadata base destination',False),
  (B+0xac20000,0x4000,'zba_chunk_startup cold C declaration',True)]:declare(k,c,addr,n,role,zero)
 c['new_architecture_inputs']=0;c['successful_callee_services']=0;c['foreign_RAM']=0
 return c

def replay_read_proof(c,accesses):
 cells=memory(c['blocks']);proof=[]
 for mode,pc,address,n,data in accesses:
  value=bytes.fromhex(data);assert all(address+j in cells for j in range(n)),(hex(pc),hex(address),'missing declared ancestor')
  if mode=='r':
   assert bytes(cells[address+j]for j in range(n))==value,(hex(pc),hex(address),'cached prefix input changed')
  else:cells.update(enumerate(value,address))
  proof.append([mode,pc,address,n])
 c['blocks']=blocks(cells)
 return proof

def cram_input(a,k,producer,pt):
 c=copy.deepcopy(producer);c['blocks']=copy.deepcopy(pt['blocks'])
 # Reuse already proven phase writer only at its exact earlier ordered point.
 wt=load(a.parent/'pmap-steal-completion-writer-target.json.gz')
 declare(k,c,B+0x7a92e04,4,'phase writer destination after actual PMAP_STEAL callback',False)
 receipt=replay_read_proof(c,wt['accesses'])
 sec=B+0x79d69e4;data,proof=section(k,sec,4);add(c,sec,4);put(c,sec,int.from_bytes(data,'little'),4)
 c['admissions'].append(dict(address=hex(sec),bytes=4,source=proof,data=data.hex(),
  role='unchanged prior explicit first-unused ID15 security initializer, not native randomized policy'))
 # The cached constructor executes conceptually on this changed ancestor only
 # if every actual read still matches. No old successful RAM is transplanted.
 ctor=load(a.parent/'early-map-zone-published-complete-target.json.gz')
 for event in ctor['architecture_events']:
  assert event['known'] and event['value']==c['architecture']['tpidr_el1']
 receipt+=replay_read_proof(c,ctor['accesses'])
 save(a.output/'ordered-constructor-read-proof.json',dict(accesses=receipt,passed=True,
  producer_precedes_phase_and_constructor=True,old_original_instructions_reexecuted=0,
  source_target=str(a.parent/'early-map-zone-published-complete-target.json.gz'),
  retained_initializer_frame=ctor['frame'],retained_original_caller=c['retained_caller']))
 # Distinct component call stack preserves both the constructor and caller.
 stack=0x8b00000;add(c,stack,0x2000)
 for addr,n,role in[(B+0xac28000,0xc000,'first three pages of actual zone_early_pages_to_cram declaration'),
  (B+0xac1be20,0x400,'zone_early_meta_array_startup cold C declaration')]:declare(k,c,addr,n,role)
 cells=memory(c['blocks'])
 u=lambda addr:int.from_bytes(bytes(cells[addr+j]for j in range(8)),'little')
 c.update(name='produced-static-map-storage-to-real-early-cram',entry=CRAM,sp=stack+0x1f00,
  registers=copy.deepcopy(producer['registers']),private_ranges=[[stack,stack+0x2000]],
  retained_initializer_frame=ctor['frame'],retained_initializer_stack=[producer['sp']-0x200,producer['sp']],
  argument_source='873512C..8735148 reads produced AC68D88/90 and actual zone_array[15]; separate function caller ABI',
  cramming_is_not_late_consumer_initialization=True)
 c['registers'][:3]=[MAP_ZONE,u(B+0xac68d88),u(B+0xac68d90)];c['registers'][30]=RETURN
 # The zero helper has not reached metadata nor published a free element.
 return c

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_early_map_inventory_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['registers'][30],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(result=plain(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,blocks=blocks(cells))

def run(a):
 out=a.output;out.mkdir(parents=True,exist_ok=True);k=KC(a.kernel)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='real PMAP_STEAL callback produces static early map storage and buddy lists before vm_map_init; exact target may not need a pmap stolen-memory call here',
  expected='complete true producer; reuse cached constructor only via ordered read proof; actual zone_cram_early reaches its first unknown CPU or memory dependency',
  native_BootArgs=False,native_startup_completion=False,late_expander_initialization=False,
  old_passed_scopes_reexecuted=0,foreign_RAM=0,successful_callee_services=0,
  explicit_inputs='same earlier CPU/thread ancestor, cold C declarations, exact component call ABI and separate cram stack; no CPU ZVA profile'))
 words,decoded=bind(a,k);ip=out/'producer-input.json.gz'
 if not ip.exists():compressed(ip,producer_input(a,k))
 producer=load(ip);p=out/'producer-target.json.gz'
 if not p.exists():compressed(p,original(producer,words,decoded))
 pt=load(p);assert(pt['status'],pt['stop'])==(0,RETURN),(pt['status'],hex(pt['stop']),pt['strict'])
 cp=out/'cram-input.json.gz'
 if not cp.exists():compressed(cp,cram_input(a,k,producer,pt))
 c=load(cp);p=out/'cram-target.json.gz'
 if not p.exists():compressed(p,original(c,words,decoded))
 ct=load(p)
 if a.targets_only:print(dict(status='TARGETS_STORED',producer_words=pt['instructions'],cram_words=ct['instructions'],stop=hex(ct['stop'])));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'early_map_inventory.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_early_map_inventory_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in[(producer,pt),(c,ct)]:
  path=co/(c['name']+'-C.json.gz')
  if not path.exists():compressed(path,reference(lib,c))
  got=load(path);private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
  ga=[r for r in got['accesses']if not private(r[2])];ta=[r for r in t['accesses']if not private(r[2])];diff={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   diff=dict(index=j,C=ga[max(0,j-2):j+5],original=ta[max(0,j-2):j+5],counts=[len(ga),len(ta)])
  gm,tm=memory(got['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
  save(co/(c['name']+'-comparison.json'),dict(access_difference=diff,RAM_difference=ram[:24],C_result=got['result'],original_stop=hex(t['stop'])))
  assert not diff,(c['name'],diff)
  assert not ram,(c['name'],ram[:16])
  r=got['result'];assert(r['status'],r['stop'])==(t['status'],t['stop'])
  assert got['strict']==t['strict'],(got['strict'],t['strict'])
  assert got['architecture_events']==t['architecture_events']and not t['Device']
  rows.append(dict(name=c['name'],status='PASS',new_original_words=t['instructions'],reads=sum(x[0]=='r'for x in ga),
   writes=sum(x[0]=='w'for x in ga),RAM_bytes=sum(not private(a)for a in gm),stop=hex(t['stop']),missing=hex(r['missing'])))
 checkpoint=out/'checkpoint.json.gz'
 if not checkpoint.exists():compressed(checkpoint,dict(provenance='ORDERED_EARLIER_ANCESTOR_EXPLICIT_COLD_C_DECLARATIONS',
  frame=ct['frame'],blocks=ct['blocks'],architecture=c['architecture'],strict=ct['strict'],
  retained_initializer_frame=c['retained_initializer_frame'],retained_initializer_stack=c['retained_initializer_stack'],
  retained_original_caller=c['retained_caller'],producer_frame=pt['frame'],source_target='cram-target.json.gz',
  phase_and_constructor='actual PMAP_STEAL producer, cached phase writer and constructor with exact ordered read proof',
  CPU_ZVA_geometry=None,native_BootArgs=None,free_elements_produced=0))
 checks=dict(status='PASS_EARLY_MAP_INVENTORY_AND_STRICT_CRAM',rows=rows,new_original_words=sum(r['new_original_words']for r in rows),
  initializer_stack_preserved=True,old_passed_scopes_reexecuted=0,foreign_RAM=0,successful_callee_services=0,
  actual_producer_complete=True,target_uses_static_startup_memory=True,usable_zone_free_elements_produced=0,
  next_dependency='7FC0C48 DC ZVA: current Bus has no cache zero-block/permission CPU profile; no pmap_steal_memory call in this target producer')
 save(out/'checks.json',checks);print(checks)

def restore_checkpoint(directory):
 c=load(Path(directory)/'checkpoint.json.gz')
 return c,memory(c['blocks']),copy.deepcopy(c['frame']),copy.deepcopy(c['architecture'])

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--output',type=Path,default=Path('../../vm-early-map-inventory'))
 p.add_argument('--parent',type=Path,default=Path('../../vm-early-map-zone'))
 p.add_argument('--results',type=Path,default=Path('../..'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C')
 run(p.parse_args())
