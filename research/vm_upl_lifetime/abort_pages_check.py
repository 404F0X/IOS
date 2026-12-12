"""Actual multiple-page UPL lookup/state/cleanup on one Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import page_lookup_check as lookup
from page_lookup_check import B,KC,STACK,U,Call,Bus,Invoke,CleanupResult,Result as LookupResult,original,load,save,compressed,put,memory,zero,pack,reference
from abort_page_setup_check import Result as SetupResult
from abort_range_check import Result as PageResult
from collapse_cleanup_check import Result as FinishResult
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
class Result(C.Structure):
 _fields_=[('prefix',CleanupResult),('setup',SetupResult),('page',PageResult),('finish',FinishResult),('pending',Call),('registers',U*31)]+[
  (n,U)for n in 'reads writes actions value stop missing width pages'.split()]+[(n,C.c_uint)for n in 'status returned loop_entered'.split()]
def cases(parent):
 base=next(c for c in load(parent/'inputs.json.gz')if c['mode']=='upl');out=[]
 for count,missing in[(2,False),(3,False),(2,True)]:
  c=copy.deepcopy(base);c.update(name='real-'+str(count)+'-page-UPL'+('-missing-second-page'if missing else'-return'),mode='pages',page_count=count,missing_second_page=missing)
  upl=c['registers'][25];obj=lookup.UPL_OBJECT;c['registers'][26]=count*0x4000;put(c,upl+0x28,count*0x4000,4)
  put(c,lookup.BUCKETS,(1<<count)-1);put(c,obj+0x2c,count,4);zero(c,upl+0x9c,0x10)
  for index in range(count):
   page=lookup.PAGE+index*0x40
   if index and not missing:zero(c,page,0x40)
   if index and missing:break
   for a,v,n in[(page+0x18,index*0x4000,8),(page+8,pack(page+0x40 if index+1<count else obj),4),
    (page+0xc,pack(page-0x40 if index else obj),4),(page+0x20,(obj>>6)&0xffffffff,4),
    (page+0x26,2,2),(page+0x2c,0x8001,4),(upl+0x94+index*8,1<<18,4)]:put(c,a,v,n)
  c['provenance']+=['new '+str(count)+'-page input; next pages must come through actual compressed memq links and real vm_page_lookup; absent second page remains a fault']
  out.append(c)
 return out
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../upl-abort-pages'))
 p.add_argument('--parent',type=Path,default=Path('../../vm-page-lookup'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 if not(a.output/'inputs.json.gz').exists():
  save(a.output/'experiment.json',dict(hypothesis='real next-page head preserves work count, resolves later pages and reaches genuine cleanup after all iterations',expected='same-Bus page identities/state and complete RAM/order/return agree with original; a missing later page preserves earlier mutations',old_inputs_replayed=0,native_inventory_added=False))
  compressed(a.output/'inputs.json.gz',cases(a.parent))
 inputs=load(a.output/'inputs.json.gz');k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 source=load(a.parent/'source.json')
 for pc,raw,op,args in source['words']:words[pc]=bytes.fromhex(raw);decoded[pc]=(op,args)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(parent='../vm-page-lookup/source.json',build='21G93',target='10063.142.1~1',new_entries=['8100048','810003C','8100398'],native_inventory=False))
 for c in inputs:
  path=a.output/(c['name']+'-target.json.gz')
  if path.exists():continue
  raw=copy.deepcopy(c)
  for b in raw['blocks']:b['data']=bytes.fromhex(b['data'])
  compressed(path,original(raw,words,decoded))
 unit=Path(__file__).with_name('abort_pages.c');units=[unit]+[unit.with_name(n+'.c')for n in('page_lookup','abort_context_cleanup','abort_context','object_lock','abort_page_setup','collapse_cleanup','object_collapse','abort_cleanup','abort_return','object_unlock','abort_finish','abort_range','error_completion')]
 library=a.output/'reference.so';build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(library)],text=True,capture_output=True)
 (a.output/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(library.resolve()));lib.vm_page_lookup_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(LookupResult)]
 lib.upl_abort_context_pages_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c in inputs:
  name=c['name'];path=a.output/(name+'-C.json.gz')
  if not path.exists():compressed(path,reference(lib,c,Result))
  g=load(path);t=load(a.output/(name+'-target.json.gz'));r=g['result'];assert not g['errors'],g['errors']
  if t['trace'][-1]==B+0x81005a8:
   m=memory(c['blocks']);caller=int.from_bytes(bytes(m[c['sp']+0xc8+j]for j in range(8)),'little')
   assert(t['status'],t['strict'],t['frame']['pc'],t['frame']['sp'])==(4,[[4,caller,caller,0]],caller,c['sp']+0xd0)
   receipt=a.output/(name+'-return-boundary-receipt.json')
   if not receipt.exists():save(receipt,dict(retired_return_pc=B+0x81005a8,saved_caller=caller,restored_sp=t['frame']['sp'],guest_reexecuted=False))
   t=dict(t,status=0,strict=[])
  assert(g['status'],r['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(name,'strict',g['strict'],t['strict'])
  gm,tm=memory(g['blocks']),memory(t['blocks']);private=lambda address:STACK<=address<c['sp']
  assert all(tm[address]==v for address,v in gm.items()if not private(address)),(name,'complete RAM')
  assert[x for x in g['accesses']if not private(x[2])]==[x for x in t['accesses']if not private(x[2])],(name,'ordered accesses')
  assert g['architecture_events']==t['architecture_events'],(name,'architecture')
  assert len(g['lookups'])==c['page_count']and r['loop_entered'],(name,'actual lookup count')
  read=lambda address,n:int.from_bytes(bytes(gm[address+j]for j in range(n)),'little')
  if c['missing_second_page']:
   assert not r['returned']and r['pages']==1 and read(lookup.PAGE+0x2c,4)==0 and read(lookup.BUCKETS,8)==0
  else:
   assert r['returned']and(r['value'],t['frame']['x'][0],r['pages'])==(0,0,c['page_count'])
   assert t['frame']['sp']==c['sp']+0xd0
   assert all(read(lookup.PAGE+i*0x40+0x2c,4)==0 for i in range(c['page_count']))
   assert read(lookup.UPL_OBJECT+0x20,8)==lookup.PAGE+(c['page_count']-1)*0x40
  rows.append(dict(name=name,status='PASS',retired_original_words=t['instructions']-(t['status']in(1,2,3)),pages=r['pages'],lookup_calls=len(g['lookups']),returned=r['returned'],stop=hex(r['stop'])))
 result=dict(status='PASS_REAL_UPL_MULTIPLE_PAGE_LOOKUP_AND_CLEANUP',rows=rows,new_original_retired_words=sum(x['retired_original_words']for x in rows),old_inputs_replayed=0,native_inventory_added=False,successful_callee_services=0)
 save(a.output/'checks.json',result);print(result)
if __name__=='__main__':main()
