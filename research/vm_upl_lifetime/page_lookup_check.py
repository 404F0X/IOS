"""Target vm_page_lookup and genuine same-Bus UPL first-page connection."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,SP,RETURN,original
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
from abort_range_check import memory,put,add
from abort_context_cleanup_check import Result as CleanupResult,OBJECT as UPL_OBJECT

OBJECT,PAGE,NEXT,ARRAY,BUCKETS,LOCKS,THREAD,CPU=[B+x for x in
 (0x16000000,0x16100000,0x16100040,0x16200000,0x16300000,0x16400000,0x16500000,0x16600000)]
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions object offset page bucket lock thread hash packed'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint)]
def pack(p):
 assert not p&63 and B<=p<B+(1<<38)
 return(p-B)>>6
def zero(c,a,n):
 assert not any(a<p['address']+len(bytes.fromhex(p['data']))and p['address']<a+n for p in c['blocks'])
 c['blocks'].append(dict(address=a,data=bytes(n).hex()))
def case(name):
 c=dict(name=name,entry=B+0x810b0b0,sp=SP,registers=[0]*30+[RETURN],blocks=[],boundaries=[],architecture={},
  mode='lookup',provenance='explicit object-lock-held software function ABI; target packed links/hash, no native page inventory',unicorn_cpu_model=3)
 zero(c,STACK,0x2000);zero(c,OBJECT,0xb0);zero(c,PAGE,0x80);zero(c,ARRAY,0x90)
 c['registers'][:2]=[OBJECT,0x4000]
 put(c,OBJECT+0x2c,1,4);put(c,OBJECT+0x20,PAGE);put(c,PAGE+0x18,0x4000)
 put(c,PAGE+8,pack(OBJECT),4);put(c,PAGE+0xc,pack(OBJECT),4)
 return c
def hashed(c,resident=1):
 put(c,OBJECT+0x20,0);put(c,OBJECT+0x2c,resident,4)
 zero(c,B+0x79d68f8,0x28);zero(c,BUCKETS,0x40);zero(c,LOCKS,0x10);zero(c,THREAD,0x500);zero(c,CPU,0x50)
 multiplier=0x9e3779b1;mask=15;offset=c['registers'][1]
 hash_id=(multiplier*(OBJECT&0xffffffff)+(multiplier^(offset>>14)))&mask
 for a,v,n in[(B+0x79d690c,multiplier,4),(B+0x79d6904,mask,4),(B+0x79d6910,BUCKETS,8),
  (B+0x79d6918,LOCKS,8),(B+0x79d68f8,ARRAY,8),(BUCKETS+hash_id*4,pack(PAGE),4),
  (THREAD+0x1a8,5,4),(THREAD+0x1a0,CPU,8),(OBJECT,pack(PAGE),4),(PAGE+0x20,(OBJECT>>6)&0xffffffff,4)]:put(c,a,v,n)
 c['architecture']['tpidr_el1']=THREAD
 return hash_id
def cases(parent):
 out=[]
 c=case('missing-object');c['registers'][0]=OBJECT+0x1000;out.append(c)
 c=case('empty-resident');put(c,OBJECT+0x2c,0,4);out.append(c)
 out.append(case('hint-hit'))
 for direction in('next','previous'):
  for indexed in(False,True):
   c=case('hint-'+direction+('-indexed'if indexed else'-direct'))
   put(c,PAGE+0x18,0);dest=ARRAY+0x30 if indexed else NEXT
   put(c,PAGE+(8 if direction=='next'else 0xc),0x80000001 if indexed else pack(dest),4);put(c,dest+0x18,0x4000)
   if indexed:zero(c,B+0x79d68f8,8);put(c,B+0x79d68f8,ARRAY)
   out.append(c)
 c=case('indexed-hint-missing-array');put(c,PAGE+0x18,0);put(c,PAGE+8,0x80000001,4);out.append(c)
 c=case('missing-hash-globals');put(c,OBJECT+0x20,0);out.append(c)
 c=case('empty-hash-bucket');i=hashed(c);put(c,BUCKETS+i*4,0,4);out.append(c)
 for mode in('first','second-direct','second-indexed','miss'):
  c=case('small-list-'+mode);hashed(c);put(c,PAGE+0x18,0 if mode!='first'else 0x4000)
  if mode.startswith('second'):
   dest=ARRAY+0x30 if mode.endswith('indexed')else NEXT
   put(c,PAGE+8,0x80000001 if mode.endswith('indexed')else pack(dest),4);put(c,dest+0x18,0x4000)
  out.append(c)
 for mode in('direct-hit','indexed-owner-collision','offset-collision-miss','zero-array','contended','missing-TPIDR','preemption-zero','preemption-AST'):
  c=case('locked-hash-'+mode);i=hashed(c,11)
  if mode=='indexed-owner-collision':
   put(c,PAGE+0x20,0,4);put(c,PAGE+0x28,0x80000001,4)
   put(c,ARRAY+0x30+0x20,(OBJECT>>6)&0xffffffff,4);put(c,ARRAY+0x30+0x18,0x4000)
  if mode=='offset-collision-miss':put(c,PAGE+0x18,0)
  if mode=='zero-array':put(c,BUCKETS+i*4,0x80000001,4);put(c,B+0x79d68f8,0)
  if mode=='contended':put(c,LOCKS,0x1234);c['boundaries']=[B+0x810b2d0]
  if mode=='missing-TPIDR':c['architecture']={}
  if mode.startswith('preemption-'):
   put(c,THREAD+0x1a8,0,4);put(c,CPU+0x44,4 if mode.endswith('AST')else 0,1)
  out.append(c)
 # The previous complete device ABI becomes a real one-page lite UPL input.
 c=copy.deepcopy(next(c for c in load(parent/'cleanup/inputs.json.gz')if c['name']=='software-device-UPL-complete-postallocator'))
 c.update(name='same-Bus-UPL-real-page-lookup-through-return',mode='upl',boundaries=[],unicorn_cpu_model=3,opaque_return_pac=True)
 upl=c['registers'][25];page=PAGE;bitmap=BUCKETS
 zero(c,page,0x40);zero(c,bitmap,8);zero(c,B+0xab81800,0x10);zero(c,upl+0x90,0xc)
 for a,v,n in[(upl+0x18,0x110,4),(upl+0x88,bitmap,8),(upl+0x94,1<<18,4),(bitmap,1,8),
  (UPL_OBJECT+0x20,page,8),(UPL_OBJECT+0x2c,1,4),(UPL_OBJECT,pack(page),4),
  (page+0x18,0,8),(page+0x20,(UPL_OBJECT>>6)&0xffffffff,4),(page+8,pack(UPL_OBJECT),4),
  (page+0xc,pack(UPL_OBJECT),4),(page+0x26,2,2),(page+0x2c,0x8001,4),(B+0xab81802,1,1)]:put(c,a,v,n)
 c['provenance']+=['distinct explicit lite-UPL/object/page/bitmap input; real lookup must return this Bus page, then ordinary page policy and lock cleanup execute']
 out.append(c);return out
def reference(lib,c,cleanup_type=CleanupResult):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];errors=[];lookups=[];calls=[]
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
  if kind!=8 or word&~31!=0xd538d080:errors.append([kind,pc,word]);return 0
  if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,ptr,out):
  call=ptr.contents;calls.append(plain(call));result=out.contents
  if call.target==B+0x810b0b0:
   r=Result();lib.vm_page_lookup_reference(C.byref(bus),call.arguments[0],call.arguments[1],call.return_pc,1,invoke,None,C.byref(r));lookups.append(plain(r))
   for field in('value','stop','missing','width','status','returned'):setattr(result,field,getattr(r,field))
   return int(not r.status and r.returned)
  result.status=4;result.stop=call.target;result.missing=call.target;result.returned=0;strict.append([4,call.target,call.target,0]);return 0
 bus=Bus(None,read,read,write,action)
 if c['mode']=='lookup':
  r=Result();status=lib.vm_page_lookup_reference(C.byref(bus),*c['registers'][:2],c['registers'][30],1,invoke,None,C.byref(r))
  if status==4 and r.stop==B+0x810b2d0:strict.append([4,r.stop,r.stop,0])
 else:
  r=cleanup_type();entry=lib.upl_abort_context_pages_reference if c['mode']=='pages'else lib.upl_abort_context_cleanup_reference
  status=entry(C.byref(bus),(U*31)(*c['registers']),c['sp'],1,invoke,None,C.byref(r))
 return dict(status=status,result=plain(r),accesses=accesses,strict=strict,architecture_events=events,errors=errors,lookups=lookups,calls=calls,
  blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vm-page-lookup'))
 p.add_argument('--parent',type=Path,default=Path('../../upl-abort-context'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--offset-abis',action='store_true',help='new plain/tagged offset CPU function inputs in a separate output directory')
 p.add_argument('--pac-offset',action='store_true',help='new signed kernel-offset software CPU input in a separate output directory')
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 if not(a.output/'inputs.json.gz').exists():
  save(a.output/'experiment.json',dict(hypothesis='target page lookup preserves exact packed pointers/hash and supplies this Bus page to the real UPL caller',expected='complete nonprivate RAM/order/actions/return match; missing inventory remains strict',native_inventory_added=False,successful_callee_services=0))
  if a.pac_offset:
   c=case('PAC-kernel-offset');c['registers'][1]=0xff9afe0000004000;put(c,PAGE+0x18,B+0x4000)
   compressed(a.output/'inputs.json.gz',[c])
  elif a.offset_abis:
   rows=[]
   for name,argument,page_offset in[('plain-kernel-offset',B+0x4000,B+0x4000),('tagged-kernel-offset',0xabfffe0000004000,B+0x4000),('tagged-nonkernel-offset',0xab00000000004000,0xab00000000004000)]:
    c=case(name);c['registers'][1]=argument;put(c,PAGE+0x18,page_offset);rows.append(c)
   compressed(a.output/'inputs.json.gz',rows)
  else:compressed(a.output/'inputs.json.gz',cases(a.parent))
 inputs=load(a.output/'inputs.json.gz');k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 windows=[(0x810b0b0,0x810b388),(0x802fb84,0x802fbd0),(0x80ffe00,0x8100670),(0x80e9f58,0x80e9fe4),(0x802dc10,0x802dcbc),(0x802e72c,0x802e8ac),(0x80e8418,0x80e8e20)]
 for lo,hi in windows:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',target='10063.142.1~1',public_source='XNU10063.141.1/osfmk/vm/vm_resident.c:2368',words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()]))
 for c in inputs:
  path=a.output/(c['name']+'-target.json.gz')
  if path.exists():continue
  raw=copy.deepcopy(c)
  raw['CPU_regime_note']='Unicorn2.1.4 default pauth_active=false; XPACI is identity in this explicit software CPU, native PAuth state remains missing'
  for b in raw['blocks']:b['data']=bytes.fromhex(b['data'])
  compressed(path,original(raw,words,decoded))
 unit=Path(__file__).with_name('page_lookup.c');units=[unit]+[unit.with_name(n+'.c')for n in('abort_context_cleanup','abort_context','object_lock','abort_page_setup','collapse_cleanup','object_collapse','abort_cleanup','abort_return','object_unlock','abort_finish','abort_range','error_completion')]
 library=a.output/'reference.so';build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(library)],text=True,capture_output=True)
 build_log=a.output/'build.log'
 if build_log.exists()and'error:'in build_log.read_text()and not(a.output/'build-first-failure.log').exists():
  (a.output/'build-first-failure.log').write_text(build_log.read_text())
 build_log.write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(library.resolve()));lib.vm_page_lookup_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.upl_abort_context_cleanup_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(CleanupResult)]
 rows=[]
 for c in inputs:
  name=c['name'];path=a.output/(name+'-C.json.gz')
  if not path.exists():compressed(path,reference(lib,c))
  g=load(path);t=load(a.output/(name+'-target.json.gz'));r=g['result'];assert not g['errors'],(name,g['errors'])
  if c['mode']=='upl'and t['trace'][-1]==B+0x81005a8:
   m=memory(c['blocks']);caller=int.from_bytes(bytes(m[c['sp']+0xc8+j]for j in range(8)),'little')
   assert(t['status'],t['strict'],t['frame']['pc'],t['frame']['sp'])==(4,[[4,caller,caller,0]],caller,c['sp']+0xd0)
   receipt=a.output/(name+'-return-boundary-receipt.json')
   if not receipt.exists():save(receipt,dict(retired_return_pc=B+0x81005a8,saved_caller=caller,restored_sp=t['frame']['sp'],guest_reexecuted=False))
   t=dict(t,status=0,strict=[])
  assert(g['status'],r['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(name,'strict',g['strict'],t['strict'],hex(r['stop']),hex(t['stop']))
  private=lambda a:STACK<=a<c['sp'];gm,tm=memory(g['blocks']),memory(t['blocks'])
  assert all(tm[a]==v for a,v in gm.items()if not private(a)),(name,'complete RAM')
  assert[x for x in g['accesses']if not private(x[2])]==[x for x in t['accesses']if not private(x[2])],(name,'ordered accesses')
  assert g['architecture_events']==t['architecture_events'],(name,'architecture')
  if r['returned']:assert(r['value'],t['frame']['sp'])==(t['frame']['x'][0],c['sp']+(0xd0 if c['mode']=='upl'else 0)),(name,'return ABI')
  if c['mode']=='lookup'and r['bucket']:
   bucket_read=next(x for x in t['accesses']if x[0]=='r'and x[1]==B+0x810b1c8)
   assert(r['bucket'],r['hash'])==(bucket_read[2],(bucket_read[2]-BUCKETS)//4),(name,'target hash bucket')
  if c['mode']=='upl':
   assert r['returned']and r['value']==0 and len(g['lookups'])==1 and g['lookups'][0]['value']==PAGE
   assert int.from_bytes(bytes(gm[PAGE+0x2c+j]for j in range(4)),'little')==0
  rows.append(dict(name=name,status='PASS',new_original_retired_words=t['instructions']-(t['status']in(1,2,3)),returned=r['returned'],stop=hex(r['stop']),ordered_accesses=sum(not private(x[2])for x in g['accesses'])))
 result=dict(status='PASS_TARGET_VM_PAGE_LOOKUP_AND_REAL_UPL_PAGE',rows=rows,new_original_retired_words=sum(x['new_original_retired_words']for x in rows),native_inventory_added=False,successful_callee_services=0,old_inputs_replayed=0)
 save(a.output/'checks.json',result);print(result)
if __name__=='__main__':main()
