"""Real inserted pages -> object free preparation -> same-Bus lookup miss."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
import page_lifecycle_check as parent
from page_lookup_check import B,KC,RETURN,original,load,save,compressed,memory,put,zero,U,Call,Bus,Read,Write,Action,Invoke,PAGE,UPL_OBJECT as OBJECT
from page_lookup_check import Result as Lookup
from page_remove_check import Result as Remove
from mmu_runtime_device_chain_check import plain
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'recovery'))
from rebind_data_21g93 import Image
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

ENTRY=B+0x810a8ec
CONSTANTS=((B+0x700eae0,16),(B+0x700e780,16))
class Result(C.Structure):
 _fields_=[('remove',Remove),('pending',Call)]+[(n,U)for n in 'stop missing width reads writes actions page preserved_ppn'.split()]+[
  (n,C.c_uint)for n in 'status returned removed initialized private_to_fictitious'.split()]

def cases(path,data):
 base=load(path/'input.json.gz');rows=[]
 for name,stage,pages,lookup in[
  ('real-single-insert-to-object-prepare','02-insert-page0',[PAGE],True),
  ('real-two-inserts-to-object-drain','03-insert-page1',[PAGE,PAGE+0x40],True),
  ('real-remove-missing-init-constant','02-insert-page0',[PAGE],False),
  ('real-remove-wanted-wakeup-boundary','02-insert-page0',[PAGE],False)]:
  t=load(path/(stage+'-target.json.gz'));assert not t['status']
  c=copy.deepcopy(base);c.update(name=name,entry=ENTRY,registers=list(t['frame']['x']),sp=parent.INSERT_SP,
   blocks=copy.deepcopy(t['blocks']),initial_q=t['frame']['q'],initial_nzcv=t['frame']['nzcv']<<28,
   pages=pages,lookup=lookup,boundaries=[],producer_target=str(path/(stage+'-target.json.gz')),
   producer_words_reexecuted=0,query_offset=(len(pages)-1)*0x4000,
   provenance='same-Bus real lifecycle insert output with original exclusive object lock retained; new free-prepare call ABI')
  if 'wanted'in name:
   old=int.from_bytes(bytes(memory(c['blocks'])[PAGE+0x2c+j]for j in range(4)),'little');put(c,PAGE+0x2c,old|2,4)
   c['provenance']+='; wanted flag is an explicit new software caller input; real wakeup has no successful service'
  if 'missing-init'not in name:
   for a,n in CONSTANTS:c['blocks'].append(dict(address=a,data=data.read(a,n).hex()))
  rows.append(c)
 for name,flags,low,array in[
  ('unowned-lopage-init',0x08000000,0x8001,False),
  ('unowned-array-init',0x08000000,0x8001,True),
  ('private-external-to-fictitious',0x02000000,1,False),
  ('private-array-to-fictitious',0x02000000,1,True),
  ('fictitious-record-preserved',0x08000000,0x11,False)]:
  c=copy.deepcopy(base);c.update(name=name,entry=ENTRY,registers=[0]*30+[RETURN],sp=parent.INSERT_SP,
   pages=[PAGE],lookup=False,boundaries=[],producer_words_reexecuted=0,
   provenance='new explicit unowned physical-page metadata function ABI; input source is lifecycle virgin input, no allocation or native inventory claimed')
  put(c,PAGE+0x24,flags,4);put(c,PAGE+0x2c,low,4);put(c,PAGE+0x30,0x12345678,4)
  if array:put(c,B+0x79d88e0,PAGE);put(c,B+0xab81af0,PAGE+0x80)
  for a,n in CONSTANTS:c['blocks'].append(dict(address=a,data=data.read(a,n).hex()))
  rows.append(c)
 return rows

def call_input(c,t,entry,page,arg1):
 x=copy.deepcopy(c);x.update(entry=entry,registers=list(t['frame']['x'])if t else list(c['registers']),
  blocks=copy.deepcopy(t['blocks']if t else c['blocks']))
 if t:x.update(initial_q=t['frame']['q'],initial_nzcv=t['frame']['nzcv']<<28)
 x['registers'][:2]=[page,arg1];x['registers'][30]=RETURN
 return x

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
  assert kind==8 and word&~31==0xd538d080
  if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);status=0
 for page in c['pages']:
  r=Result();status=lib.vm_page_free_prepare_object_reference(C.byref(bus),page,1,RETURN,1,invoke,None,C.byref(r));results.append(plain(r))
  if status:break
 found=None
 if not status and c['lookup']:
  found=Lookup();status=lib.vm_page_lookup_reference(C.byref(bus),OBJECT,c['query_offset'],RETURN,1,invoke,None,C.byref(found))
 return dict(status=status,results=results,lookup=plain(found)if found is not None else None,accesses=accesses,architecture_events=events,strict=strict,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../vm-page-lifecycle'));p.add_argument('--output',type=Path,default=Path('../../vm-free-object'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');a=p.parse_args()
 a.output.mkdir(exist_ok=True,parents=True)
 if not(a.output/'experiment.json').exists():save(a.output/'experiment.json',dict(hypothesis='real free_prepare_object consumes inserted page metadata, calls real page_remove, and restores the target page-init template while preserving physical identity and lopage',
  expected='ordered original-word persistent RAM/architecture and strict missing-input or wakeup boundaries match independent C; normal preparation returns and original lookup misses',native_allocator_claimed=False,old_passed_scopes_replayed=0))
 k=KC(a.kernel);data=Image(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for pc,h,op,args in load(a.output.parent/'vm-page-remove/source.json')['words']:
  words[pc]=bytes.fromhex(h);decoded[pc]=(op,args)
 for pc in range(ENTRY,B+0x810a9f8,4):
  w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',target='10063.142.1~1',
  public_source='xnu10063.141.1 osfmk/vm/vm_resident.c vm_page_free_prepare_object/vm_page_init',
  words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],constants=[dict(address=ad,bytes=n,data=data.read(ad,n).hex(),owner=data.owner(ad))for ad,n in CONSTANTS]))
 ip=a.output/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a.parent,data))
 inputs=load(ip)
 for c in inputs:
  previous=None
  for i,page in enumerate(c['pages']):
   inp=a.output/(c['name']+'-prepare'+str(i)+'-input.json.gz');target=a.output/(c['name']+'-prepare'+str(i)+'-target.json.gz')
   if not inp.exists():compressed(inp,call_input(c,previous,ENTRY,page,1))
   if not target.exists():compressed(target,raw(load(inp),words,decoded))
   previous=load(target)
   if previous['status']:break
  if c['lookup']and not previous['status']:
   inp=a.output/(c['name']+'-lookup-input.json.gz');target=a.output/(c['name']+'-lookup-target.json.gz')
   if not inp.exists():compressed(inp,call_input(c,previous,B+0x810b0b0,OBJECT,c['query_offset']))
   if not target.exists():compressed(target,raw(load(inp),words,decoded))
 if a.targets_only:print('SAVED_NEW_FREE_PREPARE_TARGETS',len(inputs));return
 out=a.output/'C';out.mkdir(exist_ok=True);library=out/'reference.so';d=Path(__file__).parent
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(d/(n+'.c'))for n in('free_prepare_object','page_remove','page_lookup')],'-o',str(library)],capture_output=True,text=True)
 (out/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(library.resolve()));lib.vm_page_free_prepare_object_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_page_lookup_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Lookup)]
 rows=[]
 for c in inputs:
  cp=out/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  got=load(cp);ts=[]
  for i,page in enumerate(c['pages']):
   ts.append(load(a.output/(c['name']+'-prepare'+str(i)+'-target.json.gz')))
   if ts[-1]['status']:break
  if c['lookup']and not ts[-1]['status']:ts.append(load(a.output/(c['name']+'-lookup-target.json.gz')))
  t=ts[-1];assert got['status']==t['status'],(c['name'],'status',got['results'],t['stop'])
  for r,rt in zip(got['results'],ts,strict=False):
   assert(r['status'],r['stop'])==(rt['status'],rt['stop']),(c['name'],'prepare stop',r,rt['stop'])
   assert bool(r['returned'])==(not bool(rt['status']))
  private=lambda address:parent.INSERT_SP-0x180<=address<parent.INSERT_SP
  ga=[x for x in got['accesses']if not private(x[2])];ta=[x for t in ts for x in t['accesses']if not private(x[2])]
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   save(out/(c['name']+'-difference.json'),dict(index=j,C=ga[max(0,j-3):j+7],original=ta[max(0,j-3):j+7],counts=[len(ga),len(ta)]));raise AssertionError((c['name'],'access',j))
  gm,tm=memory(got['blocks']),memory(t['blocks']);assert all(v==tm[address]for address,v in gm.items()if not private(address)),(c['name'],'RAM')
  assert got['strict']==t['strict'],(c['name'],'strict',got['strict'],t['strict'])
  assert got['architecture_events']==[e for t in ts for e in t['architecture_events']],(c['name'],'architecture')
  if c['lookup']:assert got['lookup']['value']==t['frame']['x'][0]==0
  rows.append(dict(name=c['name'],status='PASS',new_words=sum(t['instructions']-(t['status']in(1,2,3))for t in ts),stop=hex(t['stop']),
   ordered_nonprivate_accesses=len(ga),prepare_calls=len(got['results']),lookup_miss=bool(c['lookup']and got['lookup']['value']==0),
   initialized=sum(r['initialized']for r in got['results']),private_to_fictitious=sum(r['private_to_fictitious']for r in got['results'])))
 checks=dict(status='PASS_REAL_OBJECT_FREE_PREPARATION',cases=len(rows),new_retired_words=sum(r['new_words']for r in rows),rows=rows,
  old_scopes_reexecuted=0,physical_page_allocator_claimed=False,native_BootArgs_or_inventory_added=False)
 save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
