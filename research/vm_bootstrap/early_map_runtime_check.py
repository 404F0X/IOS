"""New full map/holes consumer on the four-zone/three-cram ancestor."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
for d in('ane_ap_notify','vm_upl_lifetime','typed_heap'):sys.path.insert(0,str(HERE.parent/d))
from driver_shared_resource import B,KC,RETURN,sign,auth
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,add,put
from early_map_zone_check import original,section
from zone_submap_producer_check import blocks
from early_map_allocate_check import Result as Allocate
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
class PRNG(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions generator buffer generated_words collected_bits'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
class Result(C.Structure):
 _fields_=[('allocator',Allocate),('random',PRNG*2),('pending',Call)]+[(n,U)for n in 'value stop missing width map holes random_calls'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
class Bootstrap(C.Structure):
 _fields_=[('producer',PRNG),('consumer',Result)]+[(n,U)for n in'value stop missing width'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
def persistent(value):
 if isinstance(value,C.Structure):return {n:persistent(getattr(value,n))for n,_ in value._fields_}
 if isinstance(value,C.Array):return [persistent(v)for v in value]
 return int(value)
WINDOWS=((0x80d4ed8,0x80d5084),(0x8088eb0,0x8089050),(0x8089564,0x8089ad0),(0x8089b54,0x8089d3c),(0x802f57c,0x802f5d0),(0x7fc6720,0x7fc67f0))
def bind(a):
 k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 windows=WINDOWS+(((0x8138d14,0x8138e8c),(0x802fb84,0x802fbd0))if a.case=='bootstrap'else())
 for lo,hi in windows:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
 for extra in(a.prng_source,):
  if extra is not None:
   for pc,h,op,args in load(extra)['words']:
    raw=bytes.fromhex(h)
    if pc in words:assert words[pc]==raw
    words[pc]=raw;decoded[pc]=(op,args)
 return k,words,decoded

def virgin_consumer(a):
 parent=load(a.parent/'checkpoint.json.gz');f=parent['frame']
 c=dict(name='three-crams-real-map-create-native-dependencies',entry=B+0x80d4ed8,registers=list(f['x']),blocks=copy.deepcopy(parent['blocks']),architecture=copy.deepcopy(parent['architecture']),
  initial_q=f['q'],initial_nzcv=f['nzcv']<<28,profile=1,stop_pc=RETURN,private_ranges=[[0x8d00000,0x8d02000]],sp=0x8d01f00,
  retained_original_caller=parent.get('retained_original_caller'),retained_vm_map_init_frame=copy.deepcopy(f),retained_vm_map_init_strict=parent['strict'],
  parent_checkpoint=str(a.parent/'checkpoint.json.gz'),admissions=[],ABI='new map_create_options(pmapNULL,min0,max100000,options8) function ABI with independent stack on complete four-zone/three-cram Bus',
  software_CPU_profile=parent['cpu_profile'],software_return_PAC='opaque function ABI, native PAC unknown',foreign_RAM=0,successful_callee_services=0)
 c['registers'][:4]=[0,0,0x100000,8];c['registers'][30]=RETURN
 assert not any(0x8d00000<=addr<0x8d02000 for addr in memory(c['blocks']));add(c,0x8d00000,0x2000)
 return c

def cold(a,k,c):
 c=copy.deepcopy(c);c['name']='same-three-crams-map-create-cold-runtime-inputs'
 cells=memory(c['blocks']);stats=[]
 for zone in(B+0xab61a80,B+0xab61c00):
  stats.append(int.from_bytes(bytes(cells[zone+8+i]for i in range(8)),'little'))
 for addr,n,role in[(B+0xab2e278,1,'target zone_caching_disabled cold declaration'),(B+0xabe46f8,1,'target log flag cold declaration'),
  *[(v,32,'startup zone stats including actual random round-robin receiver')for v in stats],
  (B+0x79d672c,4,'lock attributes original constant'),(B+0x700da10,8,'lock type original constant'),
  (B+0xab40bb0,4,'lock-group original flags'),(B+0xab40bc0,4,'lock-group reference cold declaration')]:
  have=[addr+i in cells for i in range(n)]
  if all(have):continue
  if any(have):raise ValueError(('partial cold object',hex(addr),n))
  data,proof=section(k,addr,n);add(c,addr,n);put(c,addr,int.from_bytes(data,'little'),n);cells.update(enumerate(data,addr))
  c['admissions'].append(dict(address=addr,bytes=n,data=data.hex(),role=role,source=proof))
 return c

def reference(a,c):
 co=a.output/a.reference_name/a.case;co.mkdir(parents=True,exist_ok=True);so=co/'reference.so'
 units=[HERE/'early_map_runtime.c',HERE/'early_map_allocate.c',HERE/'early_map_prng.c',HERE.parent/'typed_heap/iomalloc_allocator.c']
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_early_map_runtime_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_early_map_runtime_bootstrap_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Bootstrap)]
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[];pauth=[];boundary=[]
 @Read
 def rd(_,pc,addr,n,out):
  if c.get('bootstrap')and pc==B+0x80d4f08 and not boundary:boundary.append(dict(access=len(accesses),events=len(events),blocks=blocks(cells)))
  if any(addr+j not in cells for j in range(n)):strict.append([1,pc,addr,n]);return 0
  data=bytes(cells[addr+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,addr,n,data.hex()]);return 1
 @Write
 def wr(_,pc,addr,n,v):
  if any(addr+j not in cells for j in range(n)):strict.append([2,pc,addr,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,addr));accesses.append(['w',pc,addr,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  if kind==10:
   fields={B+0x81384b0:(B+0xab2f6a0,0x33e4),B+0x81384cc:(B+0xab2f6b0,0xbfd8),B+0x81384e8:(B+0xab2f6a8,0x3e6a),B+0x8138504:(B+0xab2f6b8,0xd2a),B+0x8138524:(B+0xab2f6c8,0xef3d)}
   if not c.get('bootstrap')or pc not in fields:strict.append([3,pc,word,0]);return 0
   field,div=fields[pc];modifier=(field&((1<<48)-1))|(div<<48);out[0]=sign(word,modifier,'IA');pauth.append(dict(kind=kind,pc=pc,pointer=word,modifier=modifier,value=out[0]));return 1
  if kind==9:
   if not c.get('bootstrap')or pc!=B+0x8138cc0:strict.append([3,pc,word,0]);return 0
   modifier=((B+0xab2f6b0)&((1<<48)-1))|(0xbfd8<<48)
   try:out[0]=auth(0xd73f0911,word,modifier)
   except KeyError:strict.append([3,pc,word,0]);return 0
   pauth.append(dict(kind=kind,pc=pc,pointer=word,modifier=modifier,value=out[0]));return 1
  assert kind==8
  if word==0xd53be0ca:
   ledger=c.get('counter');known=bool(ledger)and not ledger['consumed'];v=ledger['value']if known else None
   if known:ledger['consumed']+=1
  else:
   assert word&~31==0xd538d080
   known='tpidr_el1'in c['architecture'];v=c['architecture'].get('tpidr_el1')
  e=dict(kind=kind,pc=pc,operand=word,known=known)
  if known:out[0]=v;e['value']=v
  else:strict.append([3,pc,word,0])
  events.append(e);return int(known)
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));r=out.contents;r.status=4;r.stop=p.contents.target;r.missing=r.stop;strict.append([4,r.stop,r.stop,0]);return 0
 bus=Bus(None,rd,rd,wr,action);r=Bootstrap()if c.get('bootstrap')else Result()
 if c.get('bootstrap'):status=lib.vm_early_map_runtime_bootstrap_reference(C.byref(bus),c['args_source'],B+0xabe4498,(U*31)(*c['registers']),c['stop_pc'],c['profile'],invoke,None,C.byref(r))
 else:status=lib.vm_early_map_runtime_reference(C.byref(bus),(U*31)(*c['registers']),c['stop_pc'],c['profile'],invoke,None,C.byref(r))
 if status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=status,result=persistent(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,pauth=pauth,boundary=boundary,counter=c.get('counter'),blocks=blocks(cells))

def bootstrap(a,k,words,decoded):
 out=a.output;ip=out/'bootstrap-input.json.gz';pt=out/'bootstrap-producer-target.json.gz';tp=out/'bootstrap-target.json.gz';mi=out/'bootstrap-map-input.json.gz'
 if not(out/'bootstrap-source.json').exists():save(out/'bootstrap-source.json',dict(words=[[pc,w.hex(),*decoded[pc]]for pc,w in sorted(words.items())],windows=WINDOWS+((0x8138d14,0x8138e8c),(0x802fb84,0x802fbd0)),map_function=k.function(B+0x80d4ed8,'com.apple.kernel'),cached_producer_target=str(a.prng/'bootstrap-target.json.gz'),target_before_C=True,source='21G93 iPad16 kernelcache10063.142.1~1; actual map/holes and random_bits instructions; producer cached only after ordered read proof'))
 if not ip.exists():
  c=cold(a,k,virgin_consumer(a));c.update(name='same-three-crams-actual-PRNG-producer-then-map-holes',bootstrap=True,args_source=0x8e00000,counter=dict(value=0x123456789abc,consumed=0,native=False,pc=B+0x8138544,word=0xd53be0ca),private_ranges=[[0x8d00000,0x8d10000]],PRNG_domain='explicit AP LAB IA from driver_shared_resource; opaque IB return; one declared software nonce; original native entropy/CPU/PAC unknown')
  cells=memory(c['blocks']);sources=[]
  for stage in('publisher','entropy','entropy-bti-prepared-code','init'):
   sc=load(a.prng/(stage+'-input.json.gz'));st=load(a.prng/(stage+'-target.json.gz'))
   for row in sc.get('admissions',[])+st.get('image_admissions',[]):
    if 'data'not in row:continue
    addr=int(row['address'],16)if isinstance(row['address'],str)else row['address'];d=bytes.fromhex(row['data'])
    for j,v in enumerate(d):
     if addr+j in cells:assert cells[addr+j]==v,('declaration changes live Bus',hex(addr+j))
     else:cells[addr+j]=v
    sources.append(dict(row,original_input=str(a.prng/(stage+'-input.json.gz')),target_data_used='only explicit admissions/immutable image, never target.blocks'))
  c.update(blocks=blocks(cells),PRNG_admissions=sources,composition='complete same-Bus constructor/cram ancestor -> explicit Args/early_random/init function-ABI producer stages -> explicit map_create_options consumer; no stolen_count')
  compressed(ip,c)
 c=load(ip)
 if not pt.exists():
  old=load(a.prng/'bootstrap-target.json.gz');cells=memory(c['blocks']);reads=writes=readbytes=writebytes=0
  for mode,pc,addr,n,h in old['accesses']:
   data=bytes.fromhex(h);assert len(data)==n
   assert all(addr+j in cells for j in range(n)),('no target admission',hex(pc),hex(addr),n)
   if mode=='r':
    assert bytes(cells[addr+j]for j in range(n))==data,('changed producer read',hex(pc),hex(addr));reads+=1;readbytes+=n
   else:cells.update(enumerate(data,addr));writes+=1;writebytes+=n
  for e in old['architecture_events']:
   value=c['counter']['value']if e['operand']==0xd53be0ca else c['architecture'].get('tpidr_el1')
   assert e['known']and e['value']==value,('changed producer architecture',e)
  t=copy.deepcopy(old);t.update(blocks=blocks(cells),retained_sameBus_ancestor=c['parent_checkpoint'],cached_trace_reused_after_all_read_proof=True)
  compressed(pt,t)
  save(out/'producer-read-proof.json',dict(status='PASS_ALL_ORDERED_ORIGINAL_PRODUCER_READS_ON_NEW_COMPLETE_BUS',cached_original_words=old['instructions'],reads=reads,readbytes=readbytes,writes=writes,writebytes=writebytes,architecture_events=old['architecture_events'],all_private_stack_reads_included=True,all_live_overlap_bytes_unchanged=True,foreign_completed_RAM_used=0,crypto_inner_order='raw trace preserved; C comparison at semantic persistent-state boundary'))
 prod=load(pt)
 if not mi.exists():
  mc=copy.deepcopy(c);mc.pop('bootstrap');mc.update(blocks=prod['blocks'],name='map-create-after-actual-sameBus-PRNG-producer',counter=prod['counter']);compressed(mi,mc)
 if not tp.exists():compressed(tp,original(load(mi),words,decoded))
 t=load(tp)
 if a.targets_only:print(dict(result='NEW_MAP_TARGET_SAVED',instructions=t['instructions'],stop=hex(t['stop']),strict=t['strict'],producer_reused_words=prod['instructions']));return
 cp=out/a.reference_name/a.case/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(a,copy.deepcopy(c)))
 g=load(cp);private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
 assert g['boundary'],'C did not reach real map entry'
 pb=memory(g['boundary'][0]['blocks']);pr=memory(prod['blocks']);producer_diff=[hex(p)for p,v in pb.items()if not private(p)and pr[p]!=v]
 gm,tm=memory(g['blocks']),memory(t['blocks']);ramdiff=[hex(p)for p,v in gm.items()if not private(p)and tm[p]!=v]
 beats=lambda xs:[(mode,pc,addr+i,v)for mode,pc,addr,n,h in xs if not private(addr)for i,v in enumerate(bytes.fromhex(h))]
 ga=beats(g['accesses'][g['boundary'][0]['access']:]);ta=beats(t['accesses']);j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
 r=g['result']['consumer'];diff=dict(index=j,C=ga[max(0,j-8):j+24],original=ta[max(0,j-8):j+24],counts=[len(ga),len(ta)],producerRAM=producer_diff[:24],RAM=ramdiff[:24],Cstrict=g['strict'],strict=t['strict'],result=r)
 save(cp.parent/'difference.json',diff)
 assert not producer_diff,diff
 assert ga==ta,diff
 assert not ramdiff,diff
 assert(r['status'],r['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),diff
 assert g['architecture_events']==prod['architecture_events']+t['architecture_events']
 assert not t['Device']and g['counter']==prod['counter']
 if r['returned']:assert r['value']==t['frame']['x'][0]
 checks=dict(result='PASS_ACTUAL_ENTROPY_MAP_HOLES_COMPOSITION'if r['returned']else'PASS_STRICT_ENTROPY_MAP_HOLES_COMPOSITION',new_map_original_words=t['instructions'],reused_PRNG_original_words=prod['instructions'],producer_full_nonprivate_RAM_bytes=len(pb)-sum(private(p)for p in pb),map_ordered_nonprivate_bytes=len(ga),map_full_nonprivate_RAM_bytes=len(gm)-sum(private(p)for p in gm),map=hex(r['map']),holes=hex(r['holes']),random_calls=r['random_calls'],random_values=[p['value']for p in r['random']],strict=t['strict'],producer_crypto_inner_beats='semantic persistent-state comparison; raw trace retained and all reads proved on this Bus',map_ordered_accesses_equal=True,old_constructor_cram_scopes_reexecuted=0,foreign_RAM=0,stolen_count_admitted=False)
 save(out/'bootstrap-checks.json',checks);print(checks)
 if r['returned']:compressed(out/'checkpoint.json.gz',dict(frame=t['frame'],blocks=t['blocks'],architecture=c['architecture'],PRNG_counter=g['counter'],retained_vm_map_init_frame=c['retained_vm_map_init_frame'],retained_vm_map_init_strict=c['retained_vm_map_init_strict'],source_target=tp.name,check=checks,software_CPU_profile=c['software_CPU_profile'],PRNG_domain=c['PRNG_domain']))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vm-early-map-runtime'));p.add_argument('--parent',type=Path,default=Path('../../vm-early-map-cram-sequence'))
 p.add_argument('--results',type=Path,default=Path('../..'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--case',choices=['strict','bootstrap'],default='strict');p.add_argument('--prng-source',type=Path);p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');p.add_argument('--prng',type=Path,default=Path('../../vm-early-map-prng'));a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 if not(a.output/'experiment.json').exists():save(a.output/'experiment.json',dict(hypothesis='the complete four-zone/three-cram Bus supplies both real map and holes allocations; actual random_bool producer and full randomizer must execute before bit consumption',expected='map+holes actual state and return, or precise first dependency; preserved vm_map_init remains at stolen_count missing',stolen_count_admitted=False,foreign_RAM=0,successful_callee_services=0,old_scopes_reexecuted=0))
 k,words,decoded=bind(a)
 if a.case=='bootstrap':bootstrap(a,k,words,decoded);return
 ip=a.output/(a.case+'-input.json.gz');tp=a.output/(a.case+'-target.json.gz')
 if not ip.exists():
  c=virgin_consumer(a)
  if a.case!='strict':c=cold(a,k,c)
  compressed(ip,c)
 c=load(ip)
 source=a.output/(a.case+'-source.json')
 if not source.exists():save(source,dict(words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],windows=WINDOWS,extra_source=str(a.prng_source),function=k.function(B+0x80d4ed8,'com.apple.kernel'),ABI=c['ABI']))
 if not tp.exists():compressed(tp,original(c,words,decoded))
 t=load(tp)
 if a.targets_only:print(dict(result='TARGET_SAVED',case=a.case,instructions=t['instructions'],status=t['status'],stop=hex(t['stop']),strict=t['strict']));return
 cp=a.output/a.reference_name/a.case/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(a,c))
 g=load(cp);private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
 beats=lambda xs:[(mode,pc,addr+i,v)for mode,pc,addr,n,h in xs if not private(addr)for i,v in enumerate(bytes.fromhex(h))]
 ga,ta=beats(g['accesses']),beats(t['accesses'])
 if ga!=ta:
  i=next((i for i,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));save(cp.parent/'difference.json',dict(index=i,C=ga[max(0,i-8):i+16],original=ta[max(0,i-8):i+16],lengths=[len(ga),len(ta)]));raise AssertionError(('order',i))
 gm,tm=memory(g['blocks']),memory(t['blocks']);assert all(v==tm[addr]for addr,v in gm.items()if not private(addr)),'all nonprivate RAM'
 r=g['result'];assert(r['status'],r['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(r,g['strict'],t['strict'])
 assert g['architecture_events']==t['architecture_events']and not t['Device']
 if r['returned']:assert r['value']==t['frame']['x'][0]
 checks=dict(result='PASS_REAL_MAP_HOLES_RUNTIME'if r['returned']else'PASS_STRICT_MAP_RUNTIME',case=a.case,new_original_words=t['instructions'],status=r['status'],stop=hex(r['stop']),map=hex(r['map']),holes=hex(r['holes']),random_calls=r['random_calls'],ordered_nonprivate_bytes=len(ga),RAM_bytes=sum(not private(addr)for addr in gm),old_scopes_reexecuted=0,successful_callee_services=0,stolen_count_added=False)
 save(a.output/(a.case+'-checks.json'),checks);print(checks)
 if r['returned']:compressed(a.output/'checkpoint.json.gz',dict(frame=t['frame'],blocks=t['blocks'],architecture=c['architecture'],retained_vm_map_init_frame=c['retained_vm_map_init_frame'],retained_vm_map_init_strict=c['retained_vm_map_init_strict'],source_target=tp.name,check=checks))
if __name__=='__main__':main()
