"""One real free_unlocked call per inserted page, including physical release."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from page_lookup_check import B,KC,RETURN,original,load,save,compressed,memory,put,zero,pack,U,Call,Bus,Read,Write,Action,Invoke,PAGE,UPL_OBJECT as OBJECT
from page_lifecycle_check import INSERT_SP,serial
from free_prepare_queues_check import Result as Queues
from free_prepare_object_check import Result as Object
from page_release_check import Result as Release,HEAD
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

ENTRY=B+0x810a520
class Result(C.Structure):
 _fields_=[('queue',Queues),('object',Object),('unlock',Release),('release',Release),('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions page thread mutex token physical zone stats'.split()]+[(n,C.c_uint)for n in 'status returned stage'.split()]

def cases(q,k):
 # The free-object INPUT contains actual inserted pages, not prepared output.
 original_input=copy.deepcopy(next(c for c in load(q/'vm-free-object/inputs.json.gz')if c['name']=='real-two-inserts-to-object-drain'))
 original_input.update(name='real-free-unlocked-missing-queue-lock',entry=ENTRY,pages=[PAGE],lookup=False,software_stock=False,
  opaque_return_pac=True,provenance=['actual same-Bus two-page lifecycle insertion ancestor; object lock remains held',
   'new original free_unlocked call ABI; no queue-lock or physical-free inventory supplied'])
 queue=copy.deepcopy(original_input);queue.update(name='real-free-unlocked-queue-only-free-stock-missing')
 thread=queue['architecture']['tpidr_el1'];put(queue,thread+0x4a0,0x02345678,4)
 zero(queue,B+0xab81e08,8)
 table=B+0x8108f78;queue['blocks'].append(dict(address=table,data=b''.join(k.word(table+j)[0]for j in range(0,60,4)).hex()))
 queue['provenance']+=['explicit compact thread token02345678, idle page-queue mutex, immutable original jump table; free queue remains absent']
 full=copy.deepcopy(queue);full.update(name='real-two-inserts-two-full-free-unlocked-calls',pages=[PAGE,PAGE+0x40],software_stock=True)
 receiver=next(c for c in load(q/'vm-page-release/inputs.json.gz')if c['software_stock'])
 current=memory(full['blocks']);admitted=[]
 for block in receiver['blocks']:
  a=block['address'];n=len(bytes.fromhex(block['data']));present=[a+j in current for j in range(n)]
  if any(present):assert all(present),('partial receiver admission',hex(a));continue
  full['blocks'].append(copy.deepcopy(block));admitted.append(dict(address=a,bytes=n,source='vm-page-release/inputs.json.gz software receiver INPUT only'))
 full['receiver_input_admissions']=admitted
 full['provenance']+=['one-color empty physical-free-queue/counter/disabled-policy receiver INPUT reused from page_release; no release result, prepared page, CPU bank or completed RAM imported',
  'real free_unlocked must perform queue acquisition/release, remove both pages from object/hash and initialize them before vm_page_release appends either page']
 return[original_input,queue,full]

def raw(c,words,decoded):
 x=copy.deepcopy(c)
 for b in x['blocks']:b['data']=bytes.fromhex(b['data'])
 return original(x,words,decoded)

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[];results=[]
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
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  call=p.contents;calls.append(serial(call));target=call.target
  out.contents.status=4;out.contents.stop=target;out.contents.missing=target;strict.append([4,target,target,0]);return 0
 bus=Bus(None,read,read,write,action);status=0
 for page in c['pages']:
  r=Result();status=lib.vm_page_free_reference(C.byref(bus),page,1,RETURN,1,invoke,None,C.byref(r));results.append(serial(r))
  if status:break
 return dict(status=status,results=results,strict=strict,accesses=accesses,architecture_events=events,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,default=Path('../..'));p.add_argument('--output',type=Path,default=Path('../../vm-page-free'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');a=p.parse_args()
 a.output.mkdir(parents=True,exist_ok=True)
 if not(a.output/'experiment.json').exists():save(a.output/'experiment.json',dict(hypothesis='actual810A520 free_unlocked connects page-queue lock and prepare, object remove/init, and physical release on the original inserted-page Bus',
  expected='strict missing queue/free inventory is retained, while the explicit receiver INPUT ABI frees both inserted pages with actual full call bodies and no successful services',old_scopes_reexecuted=0,native_boot_or_inventory_claimed=False))
 k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for directory in('vm-free-object','vm-free-queues','vm-page-release'):
  for pc,h,op,args in load(a.q/directory/'source.json')['words']:
   w=bytes.fromhex(h)
   if pc in words:assert words[pc]==w
   words[pc]=w;decoded[pc]=(op,args)
 for pc in range(ENTRY,B+0x810a688,4):
  w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',target='10063.142.1~1',function=k.function(ENTRY,'com.apple.kernel'),
  words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],public_source='xnu10063.141.1 vm_resident.c vm_page_free_unlocked',
  ancestors=['vm-page-lifecycle/03-insert-page1-target.json.gz'],receiver_input='vm-page-release/inputs.json.gz[software_stock]'))
 ip=a.output/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a.q,k))
 inputs=load(ip);targets={}
 ast_ip=a.output/'AST-extension-input.json.gz'
 if not ast_ip.exists():
  c=copy.deepcopy(next(c for c in inputs if c['software_stock']));c.update(name='real-free-queue-unlock-AST-preserves-caller',pages=[PAGE],software_stock=False,pending_AST=True)
  cells=memory(c['blocks']);thread=c['architecture']['tpidr_el1'];cpu=int.from_bytes(bytes(cells[thread+0x1a0+j]for j in range(8)),'little');put(c,cpu+0x44,4,1)
  c['provenance']+=['new AST-request input bit4 at existing CPU+44; 802CB84 tail-B must retain original free_unlocked continuation810A684']
  compressed(ast_ip,c)
 inputs.append(load(ast_ip))
 for c in inputs:
  previous=None;ts=[]
  for i,page in enumerate(c['pages']):
   inp=a.output/(c['name']+'-free'+str(i)+'-input.json.gz');target=a.output/(c['name']+'-free'+str(i)+'-target.json.gz')
   if not inp.exists():
    x=copy.deepcopy(c)
    if previous:x.update(blocks=previous['blocks'],registers=list(previous['frame']['x']),initial_q=previous['frame']['q'],initial_nzcv=previous['frame']['nzcv']<<28)
    x['registers'][:2]=[page,1];x['registers'][30]=RETURN;compressed(inp,x)
   if not target.exists():compressed(target,raw(load(inp),words,decoded))
   previous=load(target);ts.append(previous)
   if previous['status']:break
  targets[c['name']]=ts
 if a.targets_only:print([(n,[dict(stop=hex(t['stop']),status=t['status'])for t in ts])for n,ts in targets.items()]);return
 d=Path(__file__).parent;out=a.output/'C-linked';out.mkdir(exist_ok=True);libpath=out/'reference.so'
 units=('page_free','free_prepare_queues','free_prepare_object','page_remove','page_lookup','page_release','delayed_queue','delayed_work')
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(d/(n+'.c'))for n in units],'-o',str(libpath)],capture_output=True,text=True)
 (out/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(libpath.resolve()));lib.vm_page_free_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c in inputs:
  cp=out/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);ts=targets[c['name']];last=ts[-1];r=g['results'][-1];private=lambda address:INSERT_SP-0x300<=address<INSERT_SP
  ga=[x for x in g['accesses']if not private(x[2])];ta=[x for t in ts for x in t['accesses']if not private(x[2])]
  if ga!=ta:
   i=next((i for i,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   save(out/(c['name']+'-difference.json'),dict(index=i,C=ga[max(0,i-3):i+7],original=ta[max(0,i-3):i+7],C_count=len(ga),original_count=len(ta)));raise AssertionError((c['name'],'order',i))
  assert(g['status'],r['stop'],g['strict'])==(last['status'],last['stop'],last['strict']),(c['name'],'stop',r,g['strict'],last['strict'])
  gm,tm=memory(g['blocks']),memory(last['blocks']);assert all(v==tm[address]for address,v in gm.items()if not private(address)),(c['name'],'RAM')
  assert g['architecture_events']==[e for t in ts for e in t['architecture_events']],(c['name'],'architecture')
  get=lambda a,n:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
  if c.get('pending_AST'):
   assert r['pending']['target']==B+0x815e44c and r['pending']['return_pc']==last['frame']['x'][30]==B+0x810a684
  if c['software_stock']:
   assert all(v['returned']and v['stage']==4 and v['object']['removed']and v['object']['initialized']and v['release']['enqueued']for v in g['results'])
   assert not g['calls'],'all supported callees execute inside linked C'
   assert get(OBJECT+0x2c,4)==get(OBJECT+0x20,8)==0
   assert[get(OBJECT+o,4)for o in(0,4)]==[pack(OBJECT)]*2
   assert[get(HEAD+o,4)for o in(0,4)]==[pack(PAGE),pack(PAGE+0x40)]
   assert get(B+0xaba0fa4,4)==get(B+0xaba0b98,8)==2
   assert get(B+0xab81e08,8)==get(B+0xab81e48,8)==get(c['architecture']['tpidr_el1']+0x1a8,4)==0
   assert all(get(PAGE+i*0x40+0x24,4)==0x30000 for i in range(2))
   assert all(get(PAGE+i*0x40+0x20,4)==0 and get(PAGE+i*0x40+0x18,8)==0xffffffffffffffff for i in range(2))
  rows.append(dict(name=c['name'],status='PASS',new_retired_words=sum(t['instructions']-(t['status']in(1,2,3))for t in ts),ordered_applicable_accesses=len(ga),applicable_RAM_bytes=sum(not private(address)for address in gm),
   returned=r['returned'],stop=hex(r['stop']),full_free_calls=len(g['results']),pages_released=sum(v['release']['enqueued']for v in g['results'])))
 checks=dict(status='PASS_REAL_FREE_UNLOCKED_OBJECT_TO_PHYSICAL_QUEUE',rows=rows,new_retired_words=sum(r['new_retired_words']for r in rows),old_cases_replayed=0,native_BootArgs_or_physical_inventory_added=False,successful_callee_services=0)
 save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
