"""New actual vm_page_insert_internal -> existing same-Bus lookup."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,SP,RETURN,original
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,put
from page_lookup_check import zero,pack,OBJECT,PAGE,ARRAY,BUCKETS,LOCKS,THREAD,CPU,Result as Lookup

class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'stop missing width reads writes actions page object offset hash bucket lock thread packed'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint),('hashed',C.c_uint),('listed',C.c_uint)]
ENTRY=B+0x8107f68
def cases():
 def base(name,indexed=False):
  c=dict(name=name,entry=ENTRY,sp=SP,registers=[0]*30+[RETURN],blocks=[],boundaries=[],architecture={'tpidr_el1':THREAD},unicorn_cpu_model=3,
   provenance='explicit exclusive-object-lock-held insert ABI, virgin page and empty memq/hash; not physical page allocation',lookup=False)
  for a,n in [(STACK,0x2000),(OBJECT,0xc0),(PAGE,0x40),(B+0x79d68f8,0x28),(BUCKETS,0x40),(LOCKS,0x10),(THREAD,0x500),
   (B+0x79d88e0,8),(B+0xab81af0,8),(B+0xab9a45c,4)]:zero(c,a,n)
  c['registers'][:8]=[PAGE,OBJECT,0x4000,0,0,1,0,0];put(c,SP,0)
  put(c,OBJECT,pack(OBJECT),4);put(c,OBJECT+4,pack(OBJECT),4)
  put(c,OBJECT+0x7c,0x18000,4);put(c,OBJECT+0xac,0x80,4)
  put(c,THREAD+0x1a8,5,4)
  for a,v,n in [(B+0x79d690c,0x9e3779b1,4),(B+0x79d6904,15,4),(B+0x79d6910,BUCKETS,8),(B+0x79d6918,LOCKS,8),
   (B+0x79d68f8,PAGE,8),(B+0x79d88e0,PAGE if indexed else ARRAY,8),(B+0xab81af0,(PAGE if indexed else ARRAY)+0x90,8)]:put(c,a,v,n)
  # Ownership, offset, hash link/bucket, list links, hint and resident remain
  # empty until the actual insertion stores. No final lookup object is given.
  return c
 rows=[]
 for indexed in(False,True):
  c=base('insert-'+('indexed'if indexed else'direct')+'-then-real-lookup',indexed);c['lookup']=True;rows.append(c)
 c=base('missing-TPIDR-after-page-identity');c['architecture']={};rows.append(c)
 c=base('missing-hash-multiplier-after-page-identity')
 c['blocks']=[p for p in c['blocks']if p['address']!=B+0x79d68f8];rows.append(c)
 c=base('contended-bucket-lock-strict-WFE');put(c,LOCKS,0x1234);c['boundaries']=[B+0x81084f0];rows.append(c)
 return rows

def raw(c,words,decoded):
 x=copy.deepcopy(c)
 for b in x['blocks']:b['data']=bytes.fromhex(b['data'])
 return original(x,words,decoded)

def lookup_input(c,t):
 assert not t['status'];x=copy.deepcopy(c);x.update(entry=B+0x810b0b0,blocks=t['blocks'],registers=t['frame']['x'],sp=t['frame']['sp'],
  initial_nzcv=t['frame']['nzcv']<<28,initial_q=t['frame']['q'],boundaries=[])
 x['registers'][:2]=[OBJECT,0x4000];x['registers'][30]=RETURN
 return x

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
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
  if kind!=8 or word&~31!=0xd538d080:raise AssertionError((kind,pc,word))
  if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=8,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 status=lib.vm_page_insert_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],c['registers'][30],1,invoke,None,C.byref(r))
 if status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 found=None
 if not status and c['lookup']:
  found=Lookup();status=lib.vm_page_lookup_reference(C.byref(bus),OBJECT,0x4000,RETURN,1,invoke,None,C.byref(found))
 return dict(status=status,result=plain(r),lookup=plain(found)if found is not None else None,strict=strict,architecture_events=events,calls=calls,accesses=accesses,
  blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vm-page-insert'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');a=p.parse_args()
 a.output.mkdir(exist_ok=True,parents=True);assert(a.output/'experiment.json').exists();k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in [(0x8107f68,0x8108548),(0x802fb84,0x802fbd0),(0x810b0b0,0x810b388)]:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',target='10063.142.1~1',entry=hex(ENTRY),
  public_source='xnu10063.141.1 vm_resident.c1773..2035',extent='8107F68..8108548 pure Text; no embedded table',words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()]))
 ip=a.output/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases())
 inputs=load(ip)
 for c in inputs:
  t=a.output/(c['name']+'-insert-target.json.gz')
  if not t.exists():compressed(t,raw(c,words,decoded))
  if c['lookup']:
   first=load(t);li=a.output/(c['name']+'-lookup-input.json.gz')
   if not li.exists():compressed(li,lookup_input(c,first))
   lt=a.output/(c['name']+'-lookup-target.json.gz')
   if not lt.exists():compressed(lt,raw(load(li),words,decoded))
 if a.targets_only:print('SAVED_NEW_INSERT_TARGETS',len(inputs));return
 out=a.output/'C';out.mkdir(exist_ok=True);library=out/'reference.so';d=Path(__file__).parent
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'page_insert.c'),str(d/'page_lookup.c'),'-o',str(library)],capture_output=True,text=True)
 (out/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(library.resolve()));lib.vm_page_insert_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_page_lookup_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Lookup)]
 rows=[]
 for c in inputs:
  cp=out/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  got=load(cp);t=load(a.output/(c['name']+'-insert-target.json.gz'));ts=[t]
  if c['lookup']:ts.append(load(a.output/(c['name']+'-lookup-target.json.gz')))
  final=ts[-1];assert got['status']==final['status'],(c['name'],'status',got['result'],final['stop'])
  ga=[x for x in got['accesses']if not STACK<=x[2]<SP];ta=[x for t in ts for x in t['accesses']if not STACK<=x[2]<SP]
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   save(out/(c['name']+'-difference.json'),dict(index=j,C=ga[max(0,j-2):j+6],original=ta[max(0,j-2):j+6]));raise AssertionError((c['name'],'access',j))
  gm,tm=memory(got['blocks']),memory(final['blocks']);assert all(v==tm[address]for address,v in gm.items()if not STACK<=address<SP),(c['name'],'RAM')
  assert got['strict']==final['strict'],(c['name'],'strict',got['strict'],final['strict'])
  assert got['architecture_events']==[e for t in ts for e in t['architecture_events']],(c['name'],'architecture')
  if c['lookup']:assert got['lookup']['value']==final['frame']['x'][0]==PAGE
  rows.append(dict(name=c['name'],status='PASS',new_words=sum(t['instructions']-(t['status']in(1,2,3))for t in ts),stop=hex(final['stop']),
   ordered_nonprivate_accesses=len(ga),hashed=bool(got['result']['hashed']),listed=bool(got['result']['listed']),lookup_page=hex(PAGE)if c['lookup']else None))
 checks=dict(status='PASS_REAL_PAGE_INSERT_AND_SAME_BUS_LOOKUP',cases=len(rows),new_retired_words=sum(r['new_words']for r in rows),rows=rows,
  old_lookup_cases_executed=0,successful_callee_services=0,physical_page_allocation_claimed=False,lookup_output_prefilled=False)
 save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
