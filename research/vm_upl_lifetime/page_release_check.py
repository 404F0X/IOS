"""Actual prepared lifecycle pages -> physical free queue append/release."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from page_lifecycle_check import serial,INSERT_SP
from page_lookup_check import B,KC,STACK,RETURN,original,load,save,compressed,memory,put,zero,pack,U,Call,Bus,Read,Write,Action,Invoke,PAGE
from delayed_queue_check import QueueResult
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ENTRY=B+0x810736c;HEAD=B+0xab5de40
class Result(C.Structure):
 _fields_=[('pending',Call),('memorystatus',QueueResult)]+[(n,U)for n in 'value stop missing width reads writes actions page thread lock head packed color free_count available'.split()]+[(n,C.c_uint)for n in 'status returned enqueued unlocked'.split()]

def cases(parent):
 c=load(parent/'real-two-inserts-to-object-drain-prepare1-input.json.gz');t=load(parent/'real-two-inserts-to-object-drain-prepare1-target.json.gz');assert t['status']==0
 c=copy.deepcopy(c);c.update(name='prepared-page-native-free-stock-missing',entry=ENTRY,registers=list(t['frame']['x']),sp=INSERT_SP,blocks=copy.deepcopy(t['blocks']),initial_q=t['frame']['q'],initial_nzcv=t['frame']['nzcv']<<28,pages=[PAGE],boundaries=[],software_stock=False)
 c['registers'][:2]=[PAGE,0];c['registers'][30]=RETURN
 c['provenance']=['same-Bus actual lifecycle insert -> free_prepare_object/remove/page_init ancestor; both pages now unowned and initialized',
  'native free queue globals not supplied; current thread bank and its original software token are retained; missing free-lock backing remains strict']
 full=copy.deepcopy(c);full.update(name='prepared-two-pages-one-color-software-free-queue',pages=[PAGE,PAGE+0x40],software_stock=True)
 thread=full['architecture']['tpidr_el1'];put(full,thread+0x4a0,0x02345678,4)
 # A compact owner ID has bits28..31 available for mutex protocol flags.
 for address,n,value in[(B+0xab81e48,8,0),(B+0xab5dbcc,4,0),(B+0xaba0fa4,4,0),(B+0xab9a420,4,1),
  (B+0xab60ef0,4,0),(HEAD,8,pack(HEAD)|(pack(HEAD)<<32)),(B+0xab60314,4,0),(B+0xab60318,4,0),(B+0xab60310,4,0),
  (B+0xaba0b98,8,0),(B+0xaba0ad8,4,16),(B+0xaba0bfc,4,0),(B+0xaba0db4,4,1),(B+0xaba0fc0,4,99),
  (B+0xab35b60,4,0),(B+0xab5d8d8,4,0),(B+0xab9aa6c,4,0),(B+0xab35b5c,1,0)]:zero(full,address,n);put(full,address,value,n)
 full['provenance']+=['new explicit software free-queue receiver ABI: compact thread ID02345678, one color(mask0), self-linked empty header, idle spin lock, count0/reserved1, no waiters',
  'VM available counter16, dynamic-paging1, disabled pressure policies are explicit finite software inputs; native values are not inferred',
  'all page owner/offset/init bytes and PPN are the same ancestor actual outputs; queue links/count/head/lock/free statistics are produced only by real instructions']
 return[c,full]

def raw(c,words,decoded):
 x=copy.deepcopy(c)
 for b in x['blocks']:b['data']=bytes.fromhex(b['data'])
 return original(x,words,decoded)
def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];results=[]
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
  if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=8,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(serial(p.contents));r=out.contents;r.status=4;r.stop=p.contents.target;r.missing=r.stop;r.returned=0;strict.append([4,r.stop,r.stop,0]);return 0
 bus=Bus(None,read,read,write,action);status=0
 for page in c['pages']:
  r=Result()
  if c['entry']==B+0x802ca00:
   status=lib.vm_page_release_unlock_reference(C.byref(bus),*c['registers'][:3],RETURN,1,invoke,None,C.byref(r))
  else:status=lib.vm_page_release_reference(C.byref(bus),page,0,RETURN,1,invoke,None,C.byref(r))
  results.append(serial(r))
  if status:break
 return dict(status=status,results=results,strict=strict,accesses=accesses,architecture_events=events,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vm-page-release'));p.add_argument('--parent',type=Path,default=Path('../../vm-free-object'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--unlock-only',action='store_true',help='only new exported802CA00 nonspin ABI; do not replay release cases');a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 if not(a.output/'experiment.json').exists():save(a.output/'experiment.json',dict(hypothesis='the existing actual two-page object-prepare/page_init output can be consumed by target vm_page_release without owner/page fabrication; ordinary explicit one-color queue stock executes real spin lock/append/unlock/pressure tail',expected='native missing stock stops on exact original lock read; explicit compact-token ABI releases both pages in order, grows free count and restores lock/preemption, with all applicable RAM/order/actions equal independent C',old_inputs_replayed=0,native_stock_supplied=False))
 ip=a.output/('unlock-inputs.json.gz'if a.unlock_only else'inputs.json.gz')
 if not ip.exists():
  if a.unlock_only:
   c=copy.deepcopy(load(a.output/'inputs.json.gz')[1]);thread=c['architecture']['tpidr_el1'];token=0x02345678;observed=0x80000000|token
   c.update(name='exported-unlock-real-nonspin-interlock',entry=B+0x802ca00,pages=[PAGE],software_stock=False)
   c['registers'][:3]=[B+0xab81e40,thread,observed];c['registers'][30]=RETURN
   put(c,B+0xab81e48,observed)
   c['provenance']=['new explicit function802CA00 ABI: compact owner matches actual saved thread, observedW2=82345678; nonspin, no waiter/interlock, serialized singlePE',
    'same ancestor software object/thread/CPU backing, mutex initially owned; no native mutex-state observation or successful unlock service']
   save(a.output/'unlock-experiment.json',dict(hypothesis='exported real unlock API runs the nonspin interlock-acquire/release path, restoring preemption and owner without additional resources',expected='original CAS/STLR/thread-count actions and complete applicable RAM agree with C',old_release_inputs_replayed=0))
   compressed(ip,[c])
  else:compressed(ip,cases(a.parent))
 inputs=load(ip);k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={};f=k.function(ENTRY,'com.apple.kernel');assert int(f['end'],16)==B+0x8107b48
 for lo,hi in[(0x810736c,0x8107b48),(0x802ca00,0x802cb98),(0x848001c,0x84800fc),(0x80f78bc,0x80f793c),(0x8489b88,0x8489c78)]:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',function=f,public_source='XNU10063.141.1 vm_resident.c3700..3880; lock_mtx.c1182 lck_mtx_unlock_contended',ancestor='../vm-free-object/real-two-inserts-to-object-drain-prepare1-target.json.gz',words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],native_physical_pages=False))
 targets={}
 for c in inputs:
  prev=None;ts=[]
  for i,page in enumerate(c['pages']):
   inp=a.output/(c['name']+'-release'+str(i)+'-input.json.gz');target=a.output/(c['name']+'-release'+str(i)+'-target.json.gz')
   if not inp.exists():
    x=copy.deepcopy(c)
    if prev:x.update(blocks=prev['blocks'],registers=list(prev['frame']['x']),initial_q=prev['frame']['q'],initial_nzcv=prev['frame']['nzcv']<<28)
    if c['entry']==ENTRY:x['registers'][:2]=[page,0]
    x['registers'][30]=RETURN;compressed(inp,x)
   if not target.exists():compressed(target,raw(load(inp),words,decoded))
   prev=load(target);ts.append(prev)
   if prev['status']:break
  targets[c['name']]=ts
 if a.targets_only:print([(name,[hex(t['stop'])for t in ts])for name,ts in targets.items()]);return
 d=Path(__file__).parent;libpath=a.output/'reference.so'
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(d/(n+'.c'))for n in('page_release','delayed_queue','delayed_work')],'-o',str(libpath)],capture_output=True,text=True)
 (a.output/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(libpath.resolve()));lib.vm_page_release_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_page_release_unlock_reference.argtypes=[C.POINTER(Bus),U,U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c in inputs:
  cp=a.output/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);ts=targets[c['name']];last=ts[-1];r=g['results'][-1];private=lambda address:INSERT_SP-0x200<=address<INSERT_SP
  ga=[x for x in g['accesses']if not private(x[2])];ta=[x for t in ts for x in t['accesses']if not private(x[2])]
  if ga!=ta:
   i=next((i for i,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   save(a.output/(c['name']+'-difference.json'),dict(index=i,C=ga[max(0,i-3):i+7],original=ta[max(0,i-3):i+7],C_count=len(ga),original_count=len(ta)));raise AssertionError((c['name'],'order',i))
  assert(g['status'],r['stop'],g['strict'])==(last['status'],last['stop'],last['strict']),(c['name'],'stop',r,g['strict'],last['strict'])
  gm,tm=memory(g['blocks']),memory(last['blocks']);assert all(v==tm[address]for address,v in gm.items()if not private(address)),(c['name'],'RAM')
  assert g['architecture_events']==[e for t in ts for e in t['architecture_events']],(c['name'],'architecture')
  get=lambda a,n:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
  if c['software_stock']:
   assert all(v['returned']and v['enqueued']and v['unlocked']for v in g['results'])
   assert[get(HEAD+o,4)for o in(0,4)]==[pack(PAGE),pack(PAGE+0x40)]
   assert[get(PAGE+o,4)for o in(0,4)]==[pack(PAGE+0x40),pack(HEAD)]
   assert[get(PAGE+0x40+o,4)for o in(0,4)]==[pack(HEAD),pack(PAGE)]
   assert get(B+0xaba0fa4,4)==get(B+0xaba0b98,8)==2
   assert get(B+0xab81e48,8)==0 and get(c['architecture']['tpidr_el1']+0x1a8,4)==0
   assert all(get(PAGE+i*0x40+0x24,4)==0x30000 for i in range(2))
  if a.unlock_only:
   assert r['returned']and r['unlocked']and not r['enqueued']
   assert get(B+0xab81e48,8)==0 and get(c['architecture']['tpidr_el1']+0x1a8,4)==0
  rows.append(dict(name=c['name'],status='PASS',new_retired_words=sum(t['instructions']-(t['status']in(1,2,3))for t in ts),ordered_applicable_accesses=len(ga),applicable_RAM_bytes=sum(not private(address)for address in gm),returned=r['returned'],stop=hex(r['stop']),pages_enqueued=sum(v['enqueued']for v in g['results']),free_count=r['free_count'],available=r['available']))
 checks=dict(status='PASS_REAL_VM_PAGE_RELEASE_FREE_QUEUE_LIFECYCLE',rows=rows,new_retired_words=sum(r['new_retired_words']for r in rows),old_cases_replayed=0,native_stock_supplied=False,successful_callee_services=0)
 save(a.output/('unlock-checks.json'if a.unlock_only else'checks.json'),checks);print(checks)
if __name__=='__main__':main()
