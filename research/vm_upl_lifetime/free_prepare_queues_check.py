"""New same-Bus lifecycle queue-preparation and explicit queue-state ABIs."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import page_lifecycle_check as parent
from page_lookup_check import B,KC,RETURN,original,load,save,compressed,memory,put,zero,pack,U,Call,Bus,Read,Write,Action,Invoke,PAGE,UPL_OBJECT as OBJECT
from mmu_runtime_device_chain_check import plain
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

ENTRY,QUEUES,SPECIAL,TABLE=B+0x810a688,B+0x81088dc,B+0x8109fb8,B+0x8108f78
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'stop missing width reads writes actions page object next previous queue state special'.split()]+[(n,C.c_uint)for n in 'status returned unqueued special_removed'.split()]

def add(c,a,n,value=0):
 cells=memory(c['blocks']);assert not any(a+j in cells for j in range(n)),hex(a)
 c['blocks'].append(dict(address=a,data=value.to_bytes(n,'little').hex()))

def cases(path,k):
 base=load(path/'input.json.gz');t=load(path/'03-insert-page1-target.json.gz');rows=[]
 def fresh(name,entry=ENTRY,flags=None,table=True):
  c=copy.deepcopy(base);c.update(name=name,entry=entry,registers=list(t['frame']['x']),sp=parent.INSERT_SP,blocks=copy.deepcopy(t['blocks']),
   initial_q=t['frame']['q'],initial_nzcv=t['frame']['nzcv']<<28,boundaries=[],opaque_return_pac=True,unicorn_cpu_model=3,
   producer=str(path/'03-insert-page1-target.json.gz'),producer_words_reexecuted=0,
   provenance=['actual same-Bus two-page insertion output; exclusive object lock remains held',
    'new explicit function ABI with queue lock held contract; named software queue/global metadata below are separate declared inputs; native inventory unknown'])
  c['registers'][:2]=[PAGE,1];c['registers'][30]=RETURN
  if flags is not None:put(c,PAGE+0x24,flags,4)
  if table:c['blocks'].append(dict(address=TABLE,data=b''.join(k.word(TABLE+j)[0]for j in range(0,60,4)).hex()))
  rows.append(c);return c
 def active(name,page=PAGE,special=False,internal=False):
  c=fresh(name,flags=10<<16);c['registers'][0]=page
  # Explicit two-member active-Q ABI; listq/hash/ownership still come from insert.
  head=B+0xab5fe80;other=PAGE+0x40
  put(c,PAGE,pack(other),4);put(c,PAGE+4,pack(head),4)
  put(c,other,pack(head),4);put(c,other+4,pack(PAGE),4);put(c,other+0x24,10<<16,4)
  add(c,head,8,pack(PAGE)|(pack(other)<<32));add(c,B+0xaba0fac,4,2)
  add(c,B+(0xaba0ad4 if internal else 0xaba0ad8),4,2)
  if internal:put(c,OBJECT+0x7d,8,1)
  if special:
   sh=B+0xab60300;put(c,page+0x24,(10<<16)|(1<<20),4);put(c,page+0x10,pack(sh),4);put(c,page+0x14,pack(sh),4)
   add(c,sh,8,pack(page)|(pack(page)<<32));add(c,B+0xab9a5fc,4,1);add(c,B+0xab9a604,4,1)
  c['software_queue_fixture']='two real inserted pages explicitly already on active Q, counters and packed queue sentinel supplied as new entry ABI'
  return c
 fresh('actual-inserted-state2')
 fresh('explicit-not-on-Q',flags=0)
 active('active-head-external')
 active('active-tail-internal',PAGE+0x40,internal=True)
 active('active-with-donate-special',special=True)
 c=fresh('wired-tag-zero',flags=(1<<16)|3);add(c,OBJECT+0xb2,2,0);put(c,OBJECT+0x30,1,4);add(c,B+0xaba0fb4,4,1)
 c=fresh('wired-tag-accounting',flags=(1<<16)|3);add(c,OBJECT+0xb2,2,1);put(c,OBJECT+0x30,2,4);add(c,B+0xaba0fb4,4,2)
 counter=B+0x16a00000;add(c,B+0xab606d0,8,counter);add(c,counter,0x20,0x8000)
 c=fresh('gobbled-realtime',flags=(1<<22)|(1<<28));add(c,B+0xaba0bd0,4,1);add(c,B+0xaba0fb4,4,1);add(c,B+0xab5dc00,4,1)
 c=fresh('special-background-threshold-reset',SPECIAL,flags=2<<20);sh=B+0xab602c0
 put(c,PAGE+0x10,pack(sh),4);put(c,PAGE+0x14,pack(sh),4);add(c,sh,8,pack(PAGE)|(pack(PAGE)<<32))
 for a,n,v in [(B+0xab6030c,4,1),(B+0xab60ee0,1,1),(B+0xab60308,4,2),(B+0xab9a4e4,4,7)]:add(c,a,n,v)
 c=fresh('missing-jump-table',table=False)
 c=active('active-missing-count');c['blocks']=[b for b in c['blocks']if b['address']!=B+0xaba0fac]
 c=fresh('special-donate-missing-next',SPECIAL,flags=1<<20);put(c,PAGE+0x10,pack(B+0x16b00000),4);put(c,PAGE+0x14,pack(B+0x16b00000),4)
 c=fresh('local-active-missing-inventory',QUEUES,flags=9<<16)
 c=fresh('laundry-real-callee',flags=0x80000000)
 return rows

def raw(c,words,decoded):
 x=copy.deepcopy(c)
 for b in x['blocks']:b['data']=bytes.fromhex(b['data'])
 return original(x,words,decoded)

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  assert not TABLE<=a<TABLE+60
  d=v.to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  assert kind==8 and word&~31==0xd538d080
  if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 status=lib.vm_page_free_prepare_queues_reference(C.byref(bus),c['entry'],c['registers'][0],c['registers'][1],RETURN,1,invoke,None,C.byref(r))
 if status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=status,result=plain(r),accesses=accesses,architecture_events=events,strict=strict,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../vm-page-lifecycle'));p.add_argument('--output',type=Path,default=Path('../../vm-free-queues'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');a=p.parse_args()
 a.output.mkdir(exist_ok=True,parents=True)
 if not(a.output/'experiment.json').exists():save(a.output/'experiment.json',dict(hypothesis='actual queues-remove jump table and complete free-prepare queue/accounting produce the original effects from same-Bus inserted pages',
  expected='ordinary compressor/noQ/active/wired/gobbled/special paths match all nonprivate RAM and ordered accesses; missing inventory and genuine callee remain strict',
  new_input_kind='explicit function ABI queue/counter states derived from actual lifecycle pages; immutable target60B table',old_scopes_rerun=0,native_inventory_produced=False))
 k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in [(0x810a688,0x810a8ec),(0x81088dc,0x8108f78),(0x8109fb8,0x810a188),(0x802fb84,0x802fbd0)]:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',target='10063.142.1~1',public_source='xnu10063.141.1 vm_resident.c:2908,4127,8779',
  words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],jump_table=dict(address=TABLE,size=60,data=b''.join(k.word(TABLE+j)[0]for j in range(0,60,4)).hex(),immutable=True,executable=False)))
 ip=a.output/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a.parent,k))
 inputs=load(ip)
 # The original first-batch case name "laundry-real-callee" used bit31;
 # the actual KC checks bit23. Keep that immutable target/C as a high-bit
 # passthrough case, and add the genuine bit23 input under a new name.
 extra=a.output/'supplement-laundry-input.json.gz'
 if not extra.exists():
  c=copy.deepcopy(next(c for c in inputs if c['name']=='laundry-real-callee'))
  c['name']='actual-laundry-bit23-callee';put(c,PAGE+0x24,1<<23,4)
  c['software_queue_fixture']='explicit laundry bit23; real vm_pageout_steal_laundry must remain pending'
  compressed(extra,c)
 inputs.append(load(extra))
 extra=a.output/'supplement-wired-ledger-input.json.gz'
 if not extra.exists():
  c=copy.deepcopy(next(c for c in inputs if c['name']=='wired-tag-zero'))
  c['name']='wired-volatile-real-ledger-callee';put(c,OBJECT+0x7c,0x8000,4);put(c,OBJECT+0x58,B+0x16c00000,8)
  add(c,B+0xaba0fc0,4,0);add(c,B+0xaba0a20,4,1)
  c['software_queue_fixture']='explicit volatile wired object with nonnull task and accounting counters; ledger helper remains a genuine call boundary'
  compressed(extra,c)
 inputs.append(load(extra))
 for c in inputs:
  target=a.output/(c['name']+'-target.json.gz')
  if not target.exists():compressed(target,raw(c,words,decoded))
 if a.targets_only:print('SAVED_NEW_QUEUE_TARGETS',len(inputs));return
 out=a.output/'C';out.mkdir(exist_ok=True);d=Path(__file__).parent;library=out/'reference.so'
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'free_prepare_queues.c'),'-o',str(library)],capture_output=True,text=True)
 (out/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(library.resolve()));lib.vm_page_free_prepare_queues_reference.argtypes=[C.POINTER(Bus),U,U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c in inputs:
  cp=out/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);t=load(a.output/(c['name']+'-target.json.gz'));r=g['result']
  assert(g['status'],r['stop'])==(t['status'],t['stop']),(c['name'],'stop',g['status'],hex(r['stop']),t['status'],hex(t['stop']))
  assert bool(r['returned'])==(not bool(t['status']))
  private=lambda address:parent.INSERT_SP-0x200<=address<parent.INSERT_SP
  ga=[x for x in g['accesses']if not private(x[2])];ta=[x for x in t['accesses']if not private(x[2])]
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   save(out/(c['name']+'-difference.json'),dict(index=j,C=ga[max(0,j-3):j+6],original=ta[max(0,j-3):j+6],counts=[len(ga),len(ta)]));raise AssertionError((c['name'],'access',j))
  gm,tm=memory(g['blocks']),memory(t['blocks']);assert all(v==tm[x]for x,v in gm.items()if not private(x)),(c['name'],'RAM')
  # Unicorn emits both WRITE and WRITE_UNMAPPED hook receipts for a store
  # whose entire destination page is absent. Preserve the raw receipts, and
  # compare that single architectural stop after adjacent-duplicate folding.
  def stops(v):return[x for j,x in enumerate(v)if not j or x!=v[j-1]]
  gs=g['strict']or([[r['status'],r['stop'],r['missing'],r['width']]]if g['status']else[])
  if gs!=t['strict'] and not(out/(c['name']+'-strict-hook-receipts.json')).exists():
   save(out/(c['name']+'-strict-hook-receipts.json'),dict(C=gs,original=t['strict'],normalization='adjacent duplicate hook receipts at same failed access; cached C unchanged'))
  assert stops(gs)==stops(t['strict']),(c['name'],'strict',gs,t['strict'])
  assert g['architecture_events']==t['architecture_events'],(c['name'],'architecture')
  for actual in t['pending']:
   matching=[v for v in g['calls']+[r['pending']]if v['target']==actual['target']]
   assert matching,(c['name'],'missing genuine pending call',actual)
   for v in matching:
    assert v['pc']==actual['pc'] and v['return_pc']==actual['return_pc']
    for j in range(8):
     if v['defined_argument_mask']>>j&1:assert v['arguments'][j]==actual['arguments'][j]
  rows.append(dict(name=c['name'],status='PASS',new_words=t['instructions']-(t['status']in(1,2,3)),stop=hex(t['stop']),ordered_nonprivate_accesses=len(ga),returned=bool(r['returned'])))
 checks=dict(status='PASS_REAL_FREE_PREPARE_QUEUES',cases=len(rows),new_retired_words=sum(r['new_words']for r in rows),rows=rows,old_scopes_reexecuted=0,native_inventory_produced=False)
 save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
