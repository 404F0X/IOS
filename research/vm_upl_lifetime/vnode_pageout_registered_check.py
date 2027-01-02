"""Real ordinal/vector writers -> vnode publication -> APFS pageout dispatch."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import vnode_pageout_bus_check as base
from vnode_pageout_bus_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put,vr
import vnode_ops_initialize_check as ops
from early_map_inventory_check import replay_read_proof

HERE=Path(__file__).resolve().parent
PUB=B+0x81a3f7c;PUB_END=B+0x81a3fa0;PARAMETERS=B+0x17500000;UPL=B+0x17400000
class Publish(C.Structure):
 _fields_=[(n,U)for n in'stop missing width reads writes vnode parameters vector'.split()]+[('status',C.c_uint),('reached_boundary',C.c_uint)]

def initial_inputs(k):
 rows=[]
 for c in base.cases(k)[-2:]:
  c['name']='registered-'+c['name'];c['registers'][1]=UPL
  next(b for b in c['blocks']if b['address']==base.UPL)['address']=UPL
  c['blocks'].append(dict(address=ops.STACK,data=bytes(0x4000).hex()))
  g=ops.declare_producer_inputs(k,c)
  c['blocks'].append(dict(address=PARAMETERS,data=bytes(0x50).hex()))
  # The caller parameter points to still-zero raw vector storage at INPUT;
  # real registration fills it before real vnode_create publishes its pointer.
  for a,v,n in [(PARAMETERS+8,1,4),(PARAMETERS+0x28,g['vector'],8),(ops.SP+0x60,PARAMETERS,8),
   (vr.VNODE+0x70,0,2),(vr.VNODE+0xd0,0,8)]:put(c,a,v,n)
  c['provenance']+=['actual ordinal and APFS registration writers run before vnode_create publication and pageout',
   'vnode_fsparam INPUT points to raw zero vector storage; completed slots/ordinals are never supplied',
   'UPL software backing is disjoint from operation-registration vfs_fsentry carrier']
  c['producer_abi']=[ops.stage_abi(c,ops.ORD),ops.stage_abi(c,ops.REG)]
  c['publisher_abi']=dict(entry=PUB,registers=[0]*31,sp=ops.SP,initial_q=bytes(512).hex(),initial_nzcv=0)
  c['publisher_abi']['registers'][21]=vr.VNODE;c['publisher_abi']['registers'][30]=PUB_END
  rows.append(c)
 return rows

def reuse(c,t,old,receipt):
 for name in ('entry','sp','registers','initial_q','initial_nzcv'):assert c[name]==old[name],('changed original CPU ABI',name)
 assert not t['architecture_events']
 proof=replay_read_proof(c,t['accesses']);save(receipt,dict(passed=True,accesses=proof,initial_CPU_ABI_unchanged=True,old_original_words_reexecuted=0))
 result=copy.deepcopy(t);result['blocks']=copy.deepcopy(c['blocks']);result['cached_original_prefix']=True
 return result

def original_stages(k,out,c,w,d,parent):
 name=c['name'];previous=None;targets=[]
 for label,abi in [('ordinals',c['producer_abi'][0]),('apfs-registration',c['producer_abi'][1]),('vnode-publish',c['publisher_abi']),
  ('pageout',dict(entry=base.ENTRY,registers=c['registers'],sp=c['sp'],initial_q=c['initial_q'],initial_nzcv=c['initial_nzcv']))]:
  ip=out/(name+'-'+label+'-input.json.gz');tp=out/(name+'-'+label+'-target.json.gz')
  if not ip.exists():
   inp=copy.deepcopy(c);inp.update(abi);inp['name']=name+'-'+label
   if previous:inp['blocks']=copy.deepcopy(previous['blocks'])
   if label in('ordinals','apfs-registration'):inp.update(initial_q=bytes(512).hex(),initial_nzcv=0)
   compressed(ip,inp)
  inp=load(ip)
  if not tp.exists():
   if label in('ordinals','apfs-registration'):
    t=reuse(inp,load(parent/(label+'-target.json.gz')),load(parent/(label+'-input.json.gz')),out/(name+'-'+label+'-read-proof.json'))
   else:t=base.raw(inp,w,d)
   compressed(tp,t)
  t=load(tp);targets.append(t);previous=t
  if t['status']:break
 return targets

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[];results=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  if kind!=8 or word&~31!=0xd538d080:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action)
 for abi in c['producer_abi']:
  r=ops.Result();lib.vm_vnode_ops_initialize_reference(C.byref(bus),abi['entry'],(U*31)(*abi['registers']),abi['stop_pc'],C.byref(r))
  results.append(vr.pl.serial(r));assert not r.status
 p=Publish();abi=c['publisher_abi'];lib.vfs_vnode_publish_reference(C.byref(bus),(U*31)(*abi['registers']),abi['sp'],C.byref(p))
 results.append(vr.pl.serial(p));assert not p.status
 r=base.Result();lib.vfs_vnode_pageout_bus_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],vr.RETURN,7,invoke,None,C.byref(r))
 results.append(vr.pl.serial(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,strict=strict,results=results,calls=calls,accesses=accesses,architecture_events=events,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vfs-vnode-pageout-registered'))
 p.add_argument('--parent',type=Path,default=Path('../../vfs-vnode-ops-initialize'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=True);k=KC(a.kernel)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='real static-declaration ordinal/vector writers and vnode_create publication let both pageout branches dispatch to the target APFS implementation',
  expected='pageout ordinal47, six actually-filled vectors, published vnode operation pointer and real pending APFS call A74492C',
  completed_vector_input=False,successful_callee_services=0,native_allocator=False,old_scopes_reexecuted=0))
 w,d,src=vr.source(k,[base.ENTRY,B+0x8090af4,vr.PUT,B+0x819e554,B+0x819e1b4,B+0x802ca00])
 ow,od=ops.bind(k);w.update(ow);d.update(od)
 from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for pc in range(PUB,PUB_END,4):
  raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 if not(out/'source.json').exists():save(out/'source.json',dict(words=[[pc,v.hex(),*d[pc]]for pc,v in sorted(w.items())],
  vnode_publish=[hex(PUB),hex(PUB_END)],producer_sources=str(a.parent/'source.json'),target='21G93 / XNU10063.142.1~1'))
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,initial_inputs(k))
 inputs=load(ip);targets=[original_stages(k,out,c,w,d,a.parent)for c in inputs]
 if a.targets_only:
  print([dict(name=c['name'],stages=len(ts),words=sum(t['instructions']for t in ts),new_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),stop=hex(ts[-1]['stop']),strict=ts[-1]['strict'])for c,ts in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=['vnode_ops_initialize','vnode_publish','vnode_pageout_bus','vnode_reference','page_release','delayed_queue','delayed_work']
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/(n+'.c'))for n in units],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_vnode_ops_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(ops.Result)]
 lib.vfs_vnode_publish_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.POINTER(Publish)]
 lib.vfs_vnode_pageout_bus_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(base.Result)]
 rows=[]
 for c,ts in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);last=ts[-1];frame=c['sp']-0x100
  def private(addr):
   if ops.STACK<=addr<ops.STACK+0x4000:return not ops.SP+0x60<=addr<ops.SP+0x68
   return vr.STACK<=addr<vr.STACK+0x4000 and not frame+0x58<=addr<frame+0x98
  def beats(accesses):return[[mode,pc,addr+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for mode,pc,addr,n,data in accesses if not private(addr)for j in range(0,n,8)]
  ga=beats(g['accesses']);ta=beats([row for t in ts for row in t['accesses']]);difference={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(last['blocks']);ram=[hex(addr)for addr in gm if not private(addr)and gm[addr]!=tm[addr]]
  save(co/(c['name']+'-difference.json'),dict(accesses=difference,RAM=ram[:24],results=g['results'],original_strict=last['strict']))
  assert not difference and not ram,(c['name'],difference,ram[:24])
  assert(g['status'],g['stop'],g['strict'])==(last['status'],last['stop'],last['strict'])
  assert g['architecture_events']==[{key:value for key,value in event.items()if key!='known'}for t in ts for event in t['architecture_events']]
  value=lambda a,n:int.from_bytes(bytes(tm[a+j]for j in range(n)),'little')
  vector=value(vr.VNODE+0xd0,8);ordinal=value(B+0xab316e8,4);target=value(vector+ordinal*8,8)
  assert vector==value(B+0xae14dd8,8)==c['vnode_ops_geometry']['vector']
  assert ordinal==47 and target==last['stop']==B+0xa74492c
  call=g['calls'][-1];original=last['pending'][-1]
  assert(call['pc'],call['target'],call['return_pc'],call['arguments'][0])==(original['pc'],original['target'],original['return_pc'],original['arguments'][0])
  rows.append(dict(name=c['name'],status='PASS_REAL_APFS_DISPATCH_BOUNDARY',composed_words=sum(t['instructions']for t in ts),
   new_original_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),ordered_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm),
   ordinal=ordinal,vector=hex(vector),slot=hex(vector+ordinal*8),APFS_target=hex(target),pending=call,
   iocount=value(vr.VNODE+0x64,4),preemption=value(vr.THREAD+0x1a8,4)))
  compressed(out/(c['name']+'-checkpoint.json.gz'),dict(frame=last['frame'],blocks=last['blocks'],architecture=c['architecture'],checks=rows[-1]))
 checks=dict(status='PASS_REAL_OPERATION_WRITERS_TO_VNODE_TO_APFS_DISPATCH',cases=rows,successful_callee_services=0,native_allocator=False,old_scopes_reexecuted=0)
 save(co/'checks.json',checks);save(out/'checks.json',checks);print(checks)

if __name__=='__main__':main()
