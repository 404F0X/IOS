"""Actual UPL-produced records -> real queue lock/work/unlock/pressure tail."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import page_lookup_check as lookup
from page_lifecycle_check import serial
from page_lookup_check import B,KC,STACK,U,Call,Bus,Invoke,Read,Write,Action,original,load,save,compressed,put,memory,zero
from delayed_work_check import Result as WorkResult
from abort_pages_check import Result as AbortResult
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

CONTEXT=B+0x16800000
class QueueResult(C.Structure):
 _fields_=[('queue',WorkResult),('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions available'.split()]+[(n,C.c_uint)for n in 'status returned footprint_entered'.split()]

def cases(parent):
 abi=load(parent/'input.json.gz');ancestor=load(parent/'04-object-unlock-target.json.gz')
 assert ancestor['status']==0
 c=copy.deepcopy(abi);c.update(name='UPL-real-queue-unknown-pressure-policy',blocks=copy.deepcopy(ancestor['blocks']),initial_q=ancestor['frame']['q'],initial_nzcv=ancestor['frame']['nzcv']<<28)
 c['registers'][0]=CONTEXT;c['registers'][24]=4
 # New method-call ABI: existing active pages with absent/error processing.
 # All actual insert-produced ownership/hash/memq/resident fields are retained.
 for index in range(2):
  page=lookup.PAGE+index*0x40;put(c,page+0x24,0xa0000,4);put(c,page+0x2c,0x840d,4)
 zero(c,CONTEXT,0x208)
 for address,value,n in[(B+0xab81e08,0,4),(B+0xaba0ad8,16,4),(B+0xaba0fa4,8,4),(B+0xaba0bfc,4,4),
  (B+0xaba0db4,1,4),(B+0xaba0fc0,999,4),(B+0xab35b60,0,4)]:
  zero(c,address,n);put(c,address,value,n)
 c['provenance']=['same-Bus actual page_lifecycle after-unlock ancestor; insert-produced owners/hash/memq/offset/resident preserved',
  'new postallocator UPL API: explicit fresh 520B context input; actual writer publishes thread and context work area, no allocator success',
  'explicit active+absent page policy state and abort error4; work pointer/count/masks must come from real UPL instructions',
  'same actual software TPIDR/thread token and explicit uncontended page queue lock backing; serialized singlePE',
  'explicit finite software VM counter ABI16/8/4, compressor1 and compressed999; no native accounting claim',
  'pressure policies absent in strict case; queue release and preceding mutations must survive missing policy input']
 full=copy.deepcopy(c);full['name']='UPL-real-queue-through-pressure-return'
 for address,value,n in[(B+0xab5d8d8,0,4),(B+0xab9aa6c,0,4),(B+0xab35b5c,0,1)]:
  zero(full,address,n);put(full,address,value,n)
 full['provenance']+=['explicit disabled pressure-update and shortage policies, critical threshold0; actual target branches execute; not native policy observations']
 return[c,full]

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];queues=[];lookups=[];calls=[]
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
  call=p.contents;r=out.contents
  if call.target==B+0x810b0b0:
   v=lookup.Result();lib.vm_page_lookup_reference(C.byref(bus),call.arguments[0],call.arguments[1],call.return_pc,1,invoke,None,C.byref(v));lookups.append(serial(v))
  elif call.target==B+0x811097c:
   x=[0]*31;x[:8]=call.arguments;x[30]=call.return_pc
   v=QueueResult();lib.upl_delayed_queue_reference(C.byref(bus),(U*31)(*x),c['sp'],1,invoke,None,C.byref(v));queues.append(serial(v))
  else:
   calls.append(serial(call));r.status=4;r.stop=call.target;r.missing=call.target;r.returned=0;strict.append([4,call.target,call.target,0]);return 0
  for name in('value','stop','missing','width','status','returned'):setattr(r,name,getattr(v,name))
  return int(not v.status and v.returned)
 bus=Bus(None,read,read,write,action);r=AbortResult()
 status=lib.upl_abort_context_pages_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],1,invoke,None,C.byref(r))
 return dict(status=status,result=serial(r),queues=queues,lookups=lookups,calls=calls,accesses=accesses,strict=strict,architecture_events=events,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../upl-delayed-queue'));p.add_argument('--parent',type=Path,default=Path('../../vm-page-lifecycle'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 if not(a.output/'experiment.json').exists():save(a.output/'experiment.json',dict(hypothesis='same-Bus real UPL absent/error processing produces two delayed records; existing active state permits genuine queue acquire, record processing and release, followed by real memorystatus branches',expected='unknown pressure input stops after queue release and preceding writes; explicit disabled software policies complete the method and genuine UPL cleanup; complete applicable RAM/order/actions agree',old_cases_replayed=0,native_policy=False,successful_services=0))
 ip=a.output/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a.parent))
 inputs=load(ip);words={};decoded={}
 for parent in(a.parent,a.output.parent/'upl-delayed-work'):
  for pc,h,op,args in load(parent/'source.json')['words']:
   if pc in words:assert words[pc]==bytes.fromhex(h)
   words[pc]=bytes.fromhex(h);decoded[pc]=(op,args)
 kernel=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for lo,hi in[(0x848001c,0x84800fc),(0x80f78bc,0x80f793c),(0x8489b88,0x8489c78)]:
  for pc in range(B+lo,B+hi,4):
   w=kernel.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',parent_ancestor='../vm-page-lifecycle/04-object-unlock-target.json.gz',new_windows=[[hex(a),hex(b)]for a,b in[(0x848001c,0x84800fc),(0x80f78bc,0x80f793c),(0x8489b88,0x8489c78)]],words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],public_source='XNU10063.141.1 vm_resident.c6736..6892; vm_page.h1645 VM_CHECK_MEMORYSTATUS',policy='explicit software function inputs; absent policies fault'))
 for c in inputs:
  target=a.output/(c['name']+'-target.json.gz')
  if not target.exists():
   raw=copy.deepcopy(c)
   for b in raw['blocks']:b['data']=bytes.fromhex(b['data'])
   compressed(target,original(raw,words,decoded))
 if a.targets_only:print([(c['name'],hex(load(a.output/(c['name']+'-target.json.gz'))['stop']))for c in inputs]);return
 units=['delayed_queue','delayed_work','page_lookup','abort_pages','abort_context_cleanup','abort_context','object_lock','abort_page_setup','collapse_cleanup','object_collapse','abort_cleanup','abort_return','object_unlock','abort_finish','abort_range','error_completion'];d=Path(__file__).parent
 libpath=a.output/'reference.so';b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(d/(u+'.c'))for u in units],'-o',str(libpath)],capture_output=True,text=True)
 (a.output/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(libpath.resolve()));lib.upl_delayed_queue_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(QueueResult)]
 lib.vm_page_lookup_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(lookup.Result)]
 lib.upl_abort_context_pages_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(AbortResult)]
 rows=[]
 for c in inputs:
  cp=a.output/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);t=load(a.output/(c['name']+'-target.json.gz'));r=g['result']
  if t['trace'][-1]==B+0x81005a8:
   cm=memory(c['blocks']);caller=int.from_bytes(bytes(cm[c['sp']+0xc8+j]for j in range(8)),'little')
   assert(t['status'],t['strict'],t['frame']['pc'],t['frame']['sp'])==(4,[[4,caller,caller,0]],caller,c['sp']+0xd0)
   t=dict(t,status=0,strict=[])
  private=lambda address:STACK<=address<c['sp']
  ga=[x for x in g['accesses']if not private(x[2])];ta=[x for x in t['accesses']if not private(x[2])]
  if ga!=ta:
   i=next((i for i,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   save(a.output/(c['name']+'-difference.json'),dict(index=i,C=ga[max(0,i-3):i+7],original=ta[max(0,i-3):i+7],C_count=len(ga),original_count=len(ta)));raise AssertionError((c['name'],'access',i))
  assert(g['status'],r['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],'strict',g['strict'],t['strict'])
  gm,tm=memory(g['blocks']),memory(t['blocks']);assert all(tm[address]==v for address,v in gm.items()if not private(address)),(c['name'],'RAM')
  assert g['architecture_events']==t['architecture_events'],(c['name'],'architecture')
  get=lambda address,n:int.from_bytes(bytes(gm[address+j]for j in range(n)),'little')
  token=get(c['architecture']['tpidr_el1']+0x4a0,4)
  queue_writes=[int.from_bytes(bytes.fromhex(x[4]),'little')for x in ga if x[0]=='w'and x[2]==B+0xab81e08]
  assert queue_writes==[token,0],(c['name'],'queue lifecycle',queue_writes)
  assert get(B+0xab35b60,4)==28 and get(B+0xab81e08,4)==0
  assert len(g['queues'])==1 and g['queues'][0]['footprint_entered']
  assert sum(pc==B+0x8110a1c for pc in t['trace'])==2
  assert get(CONTEXT+8,4)==get(CONTEXT+0x18,4)==0x308
  assert[get(CONTEXT+i*16,8)for i in range(2)]==[lookup.PAGE,lookup.PAGE+0x40]
  if not g['status']:assert r['returned']and r['pages']==2 and len(g['lookups'])==2 and g['queues'][0]['returned']
  rows.append(dict(name=c['name'],status='PASS',new_retired_words=t['instructions']-(t['status']in(1,2,3)),stop=hex(r['stop']),returned=r['returned'],ordered_applicable_accesses=len(ga),applicable_RAM_bytes=sum(not private(address)for address in gm),UPL_produced_masks=['0x308','0x308'],queue_token=hex(token),queue_writes=[hex(v)for v in queue_writes],footprint_available=28))
 result=dict(status='PASS_REAL_UPL_QUEUE_AND_PRESSURE_LIFECYCLE',rows=rows,new_retired_words=sum(r['new_retired_words']for r in rows),old_cases_replayed=0,successful_services=0,native_policy_supplied=False)
 save(a.output/'checks.json',result);print(result)
if __name__=='__main__':main()
