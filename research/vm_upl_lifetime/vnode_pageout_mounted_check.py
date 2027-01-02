"""Same-Bus mount writers -> insmntque -> real vnode/APFS pageout entry."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import vnode_pageout_registered_check as registered
from early_map_inventory_check import replay_read_proof
from vnode_pageout_registered_check import base,ops,vr,B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
import mount_initialize_check as mount
import vnode_mount_associate_check as association
import apfs_pageout_entry_check as apfs

HERE=Path(__file__).resolve().parent
ASSOC=B+0x81a03e8
HELPER_STACK=0x9700000
HELPER_SP=HELPER_STACK+0x3f00

def initial(k):
 c=copy.deepcopy(registered.initial_inputs(k)[0])
 c['name']='real-mount-writers-to-APFS-missing-inode'
 geometry=mount.declare_inputs(k,c)
 c['mount_producer_geometry']=geometry
 assert not any(HELPER_STACK<=b['address']<HELPER_STACK+0x4000 for b in c['blocks'])
 c['blocks'].append(dict(address=HELPER_STACK,data=bytes(0x4000).hex()))
 mabi=mount.stage_abi(c,boundary=mount.BOUNDARY)
 x=[vr.VNODE,geometry['mount']]+[0]*28+[vr.RETURN]
 c['stages']=[
  dict(label='ordinals',**c['producer_abi'][0]),
  dict(label='apfs-registration',**c['producer_abi'][1]),
  dict(label='mount-initialize',**mabi),
  dict(label='mount-associate',entry=ASSOC,registers=x,sp=HELPER_SP),
  dict(label='vnode-publish',**c['publisher_abi']),
  dict(label='pageout-and-APFS',entry=base.ENTRY,registers=c['registers'],sp=c['sp'],
       initial_q=c['initial_q'],initial_nzcv=c['initial_nzcv'])]
 for s in c['stages']:
  s.setdefault('initial_q',bytes(512).hex());s.setdefault('initial_nzcv',0)
 c['provenance'] += [
  'mount locks/queues/fields are produced from raw storage on this initial Bus',
  'root constructor is bounded before its unresolved label allocation; subsequent helpers have explicit independent function ABIs',
  'insmntque alone publishes vnode mount pointer and updates mount membership; completed mount output is not imported',
  'filesystem volume/inode stay unproduced; no fsprivate success, inode fixture or filesystem return is supplied']
 return c

def bind(k):
 w,d,_=vr.source(k,[base.ENTRY,B+0x8090af4,vr.PUT,B+0x819e554,B+0x819e1b4,B+0x802ca00])
 for source in (ops.bind,mount.bind,association.bind,apfs.source):
  got=source(k);w.update(got[0]);d.update(got[1])
 from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for pc in range(registered.PUB,registered.PUB_END,4):
  data=k.word(pc)[0];i=next(cs.disasm(data,pc));w[pc]=data;d[pc]=(i.mnemonic,i.op_str)
 return w,d

def original(c,w,d,out,parent):
 previous=None;targets=[]
 oldname='registered-default-pager-operation-predecessor'
 for s in c['stages']:
  label=s['label'];ip=out/(label+'-input.json.gz');tp=out/(label+'-target.json.gz')
  if not ip.exists():
   inp=copy.deepcopy(c);inp.update(s)
   if previous:inp['blocks']=copy.deepcopy(previous['blocks'])
   inp['name']=c['name']+'-'+label;compressed(ip,inp)
  inp=load(ip)
  if not tp.exists():
   if label in ('ordinals','apfs-registration','vnode-publish'):
    old_input=load(parent/(oldname+'-'+label+'-input.json.gz'))
    old_target=load(parent/(oldname+'-'+label+'-target.json.gz'))
    t=registered.reuse(inp,old_target,old_input,out/(label+'-read-proof.json'))
   elif label=='mount-initialize' and (out.parent/'vfs-mount-initialize/raw-initialize-to-label-boundary-target.json.gz').exists():
    source=out.parent/'vfs-mount-initialize'
    old_input=load(source/'raw-initialize-to-label-boundary-input.json.gz')
    old_target=load(source/'raw-initialize-to-label-boundary-target.json.gz')
    for field in ('entry','sp','registers','initial_q','initial_nzcv','architecture','profile'):
     assert inp[field]==old_input[field],('changed mount producer CPU ABI',field)
    assert not old_target['status'] and old_target['stop']==mount.BOUNDARY
    for event in old_target['architecture_events']:
     assert event['known'] and event['kind']==8 and event['operand']&~31==0xd538d080
     assert event['value']==inp['architecture']['tpidr_el1']
    count=replay_read_proof(inp,old_target['accesses'])
    save(out/'mount-initialize-read-proof.json',dict(passed=True,accesses=count,
     initial_CPU_ABI_unchanged=True,TPIDR_actions_unchanged=True,old_original_words_reexecuted=0))
    t=copy.deepcopy(old_target);t['blocks']=copy.deepcopy(inp['blocks']);t['cached_original_prefix']=True
   else:t=base.raw(inp,w,d)
   compressed(tp,t)
  t=load(tp);targets.append(t);previous=t
  if t['status']:break
 return targets

def configure(lib):
 lib.vm_vnode_ops_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(ops.Result)]
 lib.vfs_mount_initialize_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(mount.Result)]
 lib.vfs_vnode_mount_associate_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(association.Result)]
 lib.vfs_vnode_publish_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.POINTER(registered.Publish)]
 lib.vfs_vnode_pageout_bus_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(base.Result)]
 lib.apfs_pageout_entry_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(apfs.Result)]

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[];results=[];children=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  if kind!=8 or word&~31!=0xd538d080:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  call=p.contents;calls.append(vr.pl.serial(call))
  if call.target==apfs.ENTRY:
   x=list(call.arguments)+[0]*22+[call.return_pc];r=apfs.Result()
   lib.apfs_pageout_entry_reference(C.byref(bus),(U*31)(*x),c['sp']-0x100,call.return_pc,7,invoke,None,C.byref(r))
   children.append(vr.pl.serial(r))
   for name in ('value','stop','missing','width','status','returned'):setattr(out.contents,name,getattr(r,name))
   return int(not r.status and r.returned)
  out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target
  strict.append([4,call.target,call.target,0]);return 0
 bus=Bus(None,read,read,write,action);status=0;stop=0
 for s in c['stages']:
  label=s['label'];x=(U*31)(*s['registers']);ret=s['registers'][30]
  if label in ('ordinals','apfs-registration'):
   r=ops.Result();lib.vm_vnode_ops_initialize_reference(C.byref(bus),s['entry'],x,ret,C.byref(r))
  elif label=='mount-initialize':
   r=mount.Result();lib.vfs_mount_initialize_reference(C.byref(bus),x,s['sp'],ret,mount.BOUNDARY,7,invoke,None,C.byref(r))
  elif label=='mount-associate':
   r=association.Result();lib.vfs_vnode_mount_associate_reference(C.byref(bus),x,s['sp'],ret,7,invoke,None,C.byref(r))
  elif label=='vnode-publish':
   r=registered.Publish();lib.vfs_vnode_publish_reference(C.byref(bus),x,s['sp'],C.byref(r))
  else:
   r=base.Result();lib.vfs_vnode_pageout_bus_reference(C.byref(bus),x,s['sp'],ret,7,invoke,None,C.byref(r))
  status=r.status;stop=r.stop;results.append(dict(stage=label,result=vr.pl.serial(r)))
  if status:
   if not strict:strict.append([status,r.stop,r.missing,r.width])
   break
 return dict(status=status,stop=stop,strict=strict,results=results,children=children,calls=calls,
  accesses=accesses,architecture_events=events,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,ts,g,out):
 record=c['sp']-0x100+0x58
 stacks=[(HELPER_STACK,HELPER_STACK+0x4000)]
 geometry=c['mount_producer_geometry']
 # Initializer declares all of its stack ranges as software component input.
 stacks.extend(geometry['private_ranges'])
 def private(a):
  if vr.STACK<=a<vr.STACK+0x4000:return not record<=a<record+0x40
  if ops.STACK<=a<ops.STACK+0x4000:return not ops.SP+0x60<=a<ops.SP+0x68
  if HELPER_SP-0x70<=a<HELPER_SP-0x30:return False
  return any(lo<=a<hi for lo,hi in stacks)
 def beats(rows):
  return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ga=beats(g['accesses']);ta=beats([r for t in ts for r in t['accesses']]);delta={}
 if ga!=ta:
  i=next((i for i,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  delta=dict(index=i,C=ga[max(0,i-2):i+8],original=ta[max(0,i-2):i+8],counts=[len(ga),len(ta)])
 gm,tm=memory(g['blocks']),memory(ts[-1]['blocks'])
 ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
 save(out/'difference.json',dict(accesses=delta,RAM=ram[:24],C=g['results'],children=g['children'],original_strict=ts[-1]['strict']))
 assert not delta and not ram,(delta,ram[:24])
 assert(g['status'],g['stop'],g['strict'])==(ts[-1]['status'],ts[-1]['stop'],ts[-1]['strict'])
 assert g['architecture_events']==[{k:v for k,v in event.items()if k!='known'}for t in ts for event in t['architecture_events']]
 assert len(ts)==len(c['stages'])
 value=lambda a,n=8:int.from_bytes(bytes(tm[a+j]for j in range(n)),'little')
 mp=geometry['mount'];vp=vr.VNODE
 assert value(vp+0xd8)==mp and value(mp+0x40)==vp and value(mp+0x48)==vp+0x20
 assert value(vp+0x28)==mp+0x40 and value(mp+0x10,4)==value(vp+0xb4,4)==1
 assert value(vp+0x58,2)&0x4000 and value(mp+0x8f8)==value(vp+0xe0)==0
 assert ts[-1]['strict']==[[1,B+0xa744978,0x98,8]]
 return dict(status='PASS_REAL_MOUNT_WRITERS_THROUGH_APFS_INODE_DEPENDENCY',
  composed_original_words=sum(t['instructions']for t in ts),
  new_original_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),
  reused_original_words=sum(t['instructions']for t in ts if t.get('cached_original_prefix')),
  ordered_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm),
  mount=hex(mp),vnode=hex(vp),mount_queue_head=hex(value(mp+0x40)),
  mount_vnode_count=value(mp+0x10,4),vnode_holds=value(vp+0xb4,4),
  vnode_iocount=value(vp+0x64,4),preemption=value(vr.THREAD+0x1a8,4),
  stop=hex(ts[-1]['stop']),strict=ts[-1]['strict'],escaped_VNOP_record_compared=True,
  mount_initialization_boundary=hex(mount.BOUNDARY),complete_mount_constructor=False,
  native_allocation=False,successful_callee_services=0,volume_or_inode_fixture=False)

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--parent',type=Path,default=Path('../../vfs-vnode-pageout-registered'))
 p.add_argument('--output',type=Path,default=Path('../../vfs-vnode-pageout-mounted'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C')
 p.add_argument('--compare-only',action='store_true',help='compare retained original/C artifacts; execute no guest or C')
 a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=True);k=KC(a.kernel)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='real mount field/queue writers and insmntque remove the NULL mount dependency, exposing APFS actual next unproduced state',
  expected='same-Bus operation registration, mount initialization, vnode association/publication and APFS stop at unproduced inode',
  complete_mount_constructor=False,completed_mount_input=False,successful_callee_services=0))
 ip=out/'input.json.gz'
 if a.compare_only:assert ip.exists(),'compare-only requires saved INPUT'
 if not ip.exists():compressed(ip,initial(k))
 c=load(ip);w,d=bind(k)
 if a.compare_only:
  for s in c['stages']:
   for suffix in ('-input.json.gz','-target.json.gz'):
    assert(out/(s['label']+suffix)).exists(),'compare-only requires all saved stages'
 if not(out/'source.json').exists():save(out/'source.json',dict(words=[[pc,v.hex(),*d[pc]]for pc,v in sorted(w.items())],target='21G93 / XNU10063.142.1~1'))
 ts=original(c,w,d,out,a.parent)
 if a.targets_only:print([dict(stage=s['label'],words=t['instructions'],cached=t.get('cached_original_prefix',False),strict=t['strict'])for s,t in zip(c['stages'],ts)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';cp=co/'C-target.json.gz'
 if a.compare_only:assert cp.exists(),'compare-only requires saved C output'
 else:
  units=['vnode_ops_initialize','mount_initialize','vnode_mount_associate','vnode_publish','vnode_pageout_bus','vnode_reference','page_release','delayed_queue','delayed_work','apfs_pageout_entry']
  build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/(name+'.c'))for name in units],'-o',str(so)],capture_output=True,text=True)
  (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
  lib=C.CDLL(str(so.resolve()));configure(lib)
  if not cp.exists():compressed(cp,reference(lib,c))
 g=load(cp);checks=compare(c,ts,g,co);save(co/'checks.json',checks);save(out/'checks.json',checks)
 last=ts[-1]
 mp=c['mount_producer_geometry']['mount']
 initialized={a+j for mode,pc,a,n,data in ts[2]['accesses']if mode=='w'for j in range(n)if mp<=a+j<mp+0xa20}
 consumed=[]
 for stage in (3,5):
  for mode,pc,addr,n,data in ts[stage]['accesses']:
   if mode=='r'and mp<=addr<mp+0xa20:
    row=dict(stage=c['stages'][stage]['label'],pc=hex(pc),offset=hex(addr-mp),width=n,
     origin='actual initializer stores'if all(addr+j in initialized for j in range(n))else'explicit zero postallocator INPUT / preceding same-Bus writes')
    if row not in consumed:consumed.append(row)
 compressed(out/'checkpoint.json.gz',dict(frame=last['frame'],strict_before_frame=last['strict_before_frame'],blocks=last['blocks'],architecture=c['architecture'],checks=checks,
  composition=dict(kind='independent function-ABI composition on one Bus',native_caller_continuity=False,
   mount_constructor_returned=False,MAC_label_allocator_unresolved=True,partial_mount_boundary=hex(mount.BOUNDARY),
   raw_mount_storage=c['mount_producer_geometry']['storage'],mount_fields_consumed=consumed,
   volume='zero from explicit postallocator INPUT; real APFS producer unresolved',
   inode='NULL published from explicit vnode_fsparam INPUT; real APFS producer unresolved')))
 print(checks)
if __name__=='__main__':main()
