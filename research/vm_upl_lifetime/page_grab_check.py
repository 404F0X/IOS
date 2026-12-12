"""Same-Bus full-free output -> real ordinary free-queue grab prefix."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from page_lookup_check import B,KC,RETURN,original,load,save,compressed,memory,put,U,Call,Bus,Read,Write,Action,Invoke,PAGE
from page_lifecycle_check import INSERT_SP,serial
from page_release_check import Result as Release,HEAD
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

ENTRY=B+0x810c2f0
class Result(C.Structure):
 _fields_=[('pending',Call),('unlock',Release)]+[(n,U)for n in 'value stop missing width reads writes actions thread percpu free_head page physical refill color stolen'.split()]+[(n,C.c_uint)for n in 'status returned refilled grabbed'.split()]

def cases(q):
 name='real-two-inserts-two-full-free-unlocked-calls';path=q/'vm-page-free'/(name+'-free1-target.json.gz');t=load(path);assert t['status']==0
 c=copy.deepcopy(next(c for c in load(q/'vm-page-free/inputs.json.gz')if c['name']==name))
 c.update(name='real-free-queue-grab-missing-percpu',entry=ENTRY,blocks=copy.deepcopy(t['blocks']),registers=list(t['frame']['x']),
  sp=INSERT_SP,initial_q=t['frame']['q'],initial_nzcv=t['frame']['nzcv']<<28,boundaries=[],opaque_return_pac=True,unicorn_cpu_model=3,
  producer_target=str(path),producer_words_reexecuted=0)
 c['registers'][0]=0;c['registers'][30]=RETURN
 c['provenance']=['actual same-Bus lifecycle: two real inserts -> two complete free_unlocked calls -> both pages on physical free queue',
  'new options0 grab function ABI; current CPU/thread/free queue/counters are inherited unchanged; no percpu cache or physical-validation inventory supplied']
 full=copy.deepcopy(c);full['name']='same-free-queue-explicit-empty-percpu-refill'
 cells=memory(full['blocks']);thread=full['architecture']['tpidr_el1'];old_offset=int.from_bytes(bytes(cells[thread+0x198+j]for j in range(8)),'little')
 # This inherited field is raw CC storage, not an initialized percpu base.
 # A new explicit entry ABI declares its software offset before execution.
 offset=0;put(full,thread+0x198,offset,8)
 declarations=[dict(address=thread+0x198,width=8,value=offset,previous=old_offset,source='new software entry ABI, replaces raw uninitialized storage')]
 for a,n,v in [(B+0xab481a0+offset,8,0),(B+0xab48198+offset,4,0),(B+0xab5dc14,4,0),(B+0xab5dbe4,4,2)]:
  assert not any(a+j in cells for j in range(n)),('new grab inventory must not overwrite any old state',hex(a))
  full['blocks'].append(dict(address=a,data=v.to_bytes(n,'little').hex()));declarations.append(dict(address=a,width=n,value=v))
 full['explicit_input_declarations']=declarations
 full['provenance']+=['new finite software entry inputs: thread+198 percpu offset0 replaces raw CC storage; empty per-CPU cache, start-color0, no delayed pages, magazine refill limit2',
  'global free head/two page links, free count2, reserved1, original physical page metadata and spin mutex are actual producer outputs; no successful page or pmap/SPTM validation is supplied']
 return[c,full]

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
  d=v.to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  assert kind==8 and word&~31==0xd538d080,(kind,pc,word)
  if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result();status=lib.vm_page_grab_reference(C.byref(bus),c['registers'][0],RETURN,1,invoke,None,C.byref(r))
 if status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=status,result=serial(r),accesses=accesses,architecture_events=events,strict=strict,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,default=Path('../..'));p.add_argument('--output',type=Path,default=Path('../../vm-page-grab'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 if not(a.output/'experiment.json').exists():save(a.output/'experiment.json',dict(hypothesis='the actual full-free-produced physical queue is consumed by target vm_page_grab_options; an explicitly empty percpu entry cache should drive genuine global dequeue/refill until the first unsourced physical-validation dependency',
  expected='first unchanged same-Bus input stops at percpu load; finite new empty cache/policy input takes an actual freed page, decrements free count and then strictly reads absent SPTM metadata',
  no_successful_page_supplied=True,physical_validation_inventory_supplied=False,old_scopes_reexecuted=0))
 k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in [(0x810c2f0,0x810cba8),(0x8726ff8,0x87270fc)]:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',target='10063.142.1~1',function=k.function(ENTRY,'com.apple.kernel'),
  public_source='xnu10063.141.1 vm_resident.c:3191 vm_page_grab_options',words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],
  binding='8086068 zone_expand_locked call; target options0 ordinary perCPU/refill algorithm matches public source'))
 ip=a.output/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a.q))
 inputs=load(ip)
 if any(d['address']>=(1<<64)for c in inputs for d in c.get('explicit_input_declarations',[])):
  corrected=a.output/'corrected-percpu-inputs.json.gz'
  if not corrected.exists():
   new=cases(a.q);new[1]['name']='same-free-queue-declared-percpu-offset-refill'
   compressed(corrected,new)
   save(a.output/'initial-fixture-correction.json',dict(reason='thread+198 was inherited rawCCCC storage; adding it as an initialized offset generated >64-bit software block addresses',
    preserved='inputs.json.gz and its two original raw targets; no C result executed',correction='new named entry input explicitly declares thread+198 offset0; pages and all actual free queue output remain inherited'))
  inputs=load(corrected)
 for c in inputs:
  target=a.output/(c['name']+'-target.json.gz')
  if not target.exists():compressed(target,raw(c,words,decoded))
 if a.targets_only:print([(c['name'],hex(load(a.output/(c['name']+'-target.json.gz'))['stop']))for c in inputs]);return
 out=a.output/'C';out.mkdir(exist_ok=True);d=Path(__file__).parent;library=out/'reference.so'
 units=('page_grab','page_release','delayed_queue','delayed_work')
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(d/(n+'.c'))for n in units],'-o',str(library)],capture_output=True,text=True)
 (out/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(library.resolve()));lib.vm_page_grab_reference.argtypes=[C.POINTER(Bus),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c in inputs:
  cp=out/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);t=load(a.output/(c['name']+'-target.json.gz'));r=g['result']
  assert(g['status'],r['stop'])==(t['status'],t['stop']),(c['name'],'stop',r,t['stop'])
  private=lambda address:INSERT_SP-0x200<=address<INSERT_SP
  ga=[x for x in g['accesses']if not private(x[2])];ta=[x for x in t['accesses']if not private(x[2])]
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   save(out/(c['name']+'-difference.json'),dict(index=j,C=ga[max(0,j-3):j+7],original=ta[max(0,j-3):j+7],counts=[len(ga),len(ta)]));raise AssertionError((c['name'],'order',j))
  gm,tm=memory(g['blocks']),memory(t['blocks']);assert all(v==tm[x]for x,v in gm.items()if not private(x)),(c['name'],'RAM')
  assert g['strict']==t['strict'],(c['name'],'strict',g['strict'],t['strict'])
  assert g['architecture_events']==t['architecture_events'],(c['name'],'architecture')
  read=lambda m,a,n:int.from_bytes(bytes(m[a+j]for j in range(n)),'little')
  rows.append(dict(name=c['name'],status='PASS',new_words=t['instructions']-(t['status']in(1,2,3)),stop=hex(t['stop']),missing=hex(r['missing']),ordered_nonprivate_accesses=len(ga),
   page=hex(r['page']),stolen=r['stolen'],returned=bool(r['returned']),free_count=read(gm,B+0xaba0fa4,4),free_head=hex(read(gm,HEAD,4)),page0_qstate=read(gm,PAGE+0x24,4)>>16&15))
 checks=dict(status='PASS_ACTUAL_FREE_TO_GRAB_PREFIX',cases=len(rows),new_retired_words=sum(r['new_words']for r in rows),rows=rows,old_scopes_reexecuted=0,full_grab_returned=False,physical_validation_inventory_supplied=False)
 save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
