"""Actual insmntque81A03E8 on explicit software vnode/mount/thread Bus inputs."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import vnode_reference_check as vr
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from vnode_pageout_bus_check import raw

HERE=Path(__file__).resolve().parent
ENTRY=B+0x81a03e8;MOUNT=B+0x17500000;NEXT=B+0x17510000
STACK=B+0x17600000;SP=STACK+0x1f00
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in
  'value stop missing width reads writes actions calls sp vnode mount old_mount queue thread'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint)]

def bind(k):
 """Return actual instruction words, decoded words, source receipt."""
 return vr.source(k,[ENTRY,B+0x802ca00])

def bind_lib(lib):
 lib.vfs_vnode_mount_associate_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]

def stage_abi(c,mount):
 """Copy input/checkpoint, declare private 0x2000-byte helper stack, set ABI.
 No mount/queue bytes are declared or repaired here. Vnode uses c['vnode']
 when present, otherwise the common software VNODE. No stack arguments.
 Panic variadic arguments [SP-0x70,SP-0x30) escape and must stay public.
 """
 c=copy.deepcopy(c)
 stack=0x9700000 if STACK<=mount<STACK+0x2000 else STACK
 size=0x4000 if stack==0x9700000 else 0x2000
 if not any(b['address']<=stack and b['address']+len(bytes.fromhex(b['data']))>=stack+size for b in c['blocks']):
  c['blocks'].append(dict(address=stack,data=bytes(size).hex()))
 c.update(associate_stack=[stack,stack+size],entry=ENTRY,sp=stack+size-0x100,registers=[c.get('vnode',vr.VNODE),mount]+[0]*28+[vr.RETURN],
  associate_profile=7,profile=1,initial_q=c.get('initial_q',bytes(512).hex()),initial_nzcv=c.get('initial_nzcv',0x20000000))
 return c

def cases(k):
 c=stage_abi(vr.fresh(),MOUNT)
 c.update(software_CPU='Unicorn MAX/CPU3 PAuth inactive; serialized LSE; opaque caller return',
  software_mount_ABI='independent empty mount queues +40/+50/+60, uncontended mutex +18; no native mount allocation',
  native_mount_allocation=False,native_PAuth=False,successful_callee_services=0)
 for a,n in[(MOUNT,0x100),(NEXT,0x100)]:c['blocks'].append(dict(address=a,data=bytes(n).hex()))
 for head in(0x40,0x50,0x60):put(c,MOUNT+head+8,MOUNT+head,8)
 out=[]
 for name,newer,populated in [('ordinary-empty',False,False),('new-empty',True,False),('ordinary-populated',False,True),('new-populated',True,True)]:
  x=copy.deepcopy(c);x['name']=name
  put(x,MOUNT+0x7c,0x10 if newer else 0,1)
  if populated:
   head=MOUNT+(0x60 if newer else 0x40)
   for a,v,n in[(head,NEXT,8),(head+8,NEXT+0x20,8),(NEXT+0x28,head,8),(MOUNT+0x10,1,4)]:put(x,a,v,n)
  out.append(x)
 x=copy.deepcopy(c);x['name']='null-request';x['registers'][1]=0;out.append(x)
 x=copy.deepcopy(c);x['name']='missing-thread';x['architecture']={};out.append(x)
 x=copy.deepcopy(c);x['name']='missing-mount-after-publication';x['blocks']=[b for b in x['blocks']if b['address']!=MOUNT];out.append(x)
 x=copy.deepcopy(c);x['name']='lock-contention-real-callee';put(x,MOUNT+0x20,0x88776655,8);out.append(x)
 x=copy.deepcopy(c);x['name']='missing-queue-pointee';put(x,MOUNT+0x40,B+0x17700000,8);out.append(x)
 x=copy.deepcopy(c);x['name']='queue-corruption-real-panic';put(x,MOUNT+0x40,NEXT,8);out.append(x)
 x=copy.deepcopy(c);x['name']='flag-conflict-real-panic';put(x,vr.VNODE+0x58,0x4000,2);out.append(x)
 x=copy.deepcopy(c);x['name']='hold-overflow-real-panic';put(x,vr.VNODE+0xb4,0x7fffffff,4);out.append(x)
 x=copy.deepcopy(c);x['name']='already-linked-real-panic';put(x,vr.VNODE+0x20,NEXT,8);put(x,vr.VNODE+0x28,MOUNT+0x40,8);out.append(x)
 x=copy.deepcopy(c);x['name']='remove-ordinary-real-drop-callee'
 for a,v,n in[(vr.VNODE+0xd8,MOUNT,8),(vr.VNODE+0x58,0x4000,2),(vr.VNODE+0x28,MOUNT+0x40,8),
  (vr.VNODE+0xb4,1,4),(MOUNT+0x40,vr.VNODE,8),(MOUNT+0x48,vr.VNODE+0x20,8),(MOUNT+0x10,1,4)]:put(x,a,v,n)
 out.append(x)
 x=copy.deepcopy(c);x['name']='no-serialized-LSE';x['profile']=0;x['associate_profile']=6;out.append(x)
 return out

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[]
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
  known=kind==8 and word&~31==0xd538d080 and'tpidr_el1'in c['architecture']
  event=dict(kind=kind,pc=pc,operand=word)
  if known:out[0]=c['architecture']['tpidr_el1'];event['value']=out[0]
  events.append(event)
  if not known:strict.append([3,pc,word,0])
  return int(known)
 @Invoke
 def invoke(_,p,out):
  call=p.contents;calls.append(vr.pl.serial(call));out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target
  strict.append([4,call.target,call.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vfs_vnode_mount_associate_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],vr.RETURN,c['associate_profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),accesses=accesses,architecture_events=events,strict=strict,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def private(c,a):
 # Panic varargs occupy +00..+3f in the associate frame and are public.
 lo,hi=c.get('associate_stack',[STACK,STACK+0x2000])
 return(vr.STACK<=a<vr.STACK+0x4000 or lo<=a<hi)and not(c['sp']-0x70<=a<c['sp']-0x30)

def compare(out,c,g,t):
 def beats(rows):return[[m,pc,a+j,min(8,n-j),d[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,d in rows if not private(c,a)for j in range(0,n,8)]
 ga,ta=beats(g['accesses']),beats(t['accesses']);difference={}
 if ga!=ta:
  j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
 gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(c,a)and gm[a]!=tm[a]]
 save(out/(c['name']+'-difference.json'),dict(accesses=difference,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
 assert not difference,(c['name'],difference)
 assert not ram,(c['name'],ram[:24])
 assert(g['status'],g['result']['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
 assert g['architecture_events']==[{key:value for key,value in e.items()if key!='known'}for e in t['architecture_events']],c['name']
 pending=g['result']['pending']
 if pending['target']:
  frame=t['frame'];lr=frame['x'][30]
  # Tail calls keep the caller return, BL calls keep PC+4.
  assert pending['target']==t['stop'] and pending['return_pc']==lr,(c['name'],pending,hex(lr))
  for j in range(8):
   if pending['defined_argument_mask']&(1<<j):assert pending['arguments'][j]==frame['x'][j],(c['name'],'arg',j)
 if not t['status']:assert(g['result']['value'],g['result']['returned'])==(t['frame']['x'][0],1),(c['name'],g['result'],t['frame']['x'][0])
 return dict(name=c['name'],status='PASS_RETURN'if not t['status']else'PASS_EXACT_BOUNDARY',words=t['instructions'],
  ordered_accesses=len(ga),RAM_bytes=sum(not private(c,a)for a in gm),stop=hex(t['stop']),strict=t['strict'],
  value=hex(g['result']['value']),queue=hex(g['result']['queue']),escaped_stack=[hex(c['sp']-0x70),hex(c['sp']-0x30)])

def profile_rejections(lib,out,inputs):
 """C-only architectural denials; no native PAuth result is supplied."""
 rows=[]
 for name,source,profile,pc,word,width in [
  ('native-sign-denied','ordinary-empty',5,B+0x81a0444,0xdac10a11,8),
  ('native-auth-denied','remove-ordinary-real-drop-callee',5,B+0x81a0418,0xdac11a30,8),
  ('opaque-return-denied','ordinary-empty',3,ENTRY,0xd503237f,0)]:
  c=copy.deepcopy(next(c for c in inputs if c['name']==source));c['associate_profile']=profile
  g=reference(lib,c);assert g['strict']==[[3,pc,word,width]],(name,g['strict'])
  before=memory(c['blocks']);after=memory(g['blocks'])
  assert all(v==after[a]for a,v in before.items()if not private(c,a)),name
  assert not g['architecture_events'] and not g['calls'],name
  rows.append(dict(name=name,status='PASS_EXPLICIT_ARCHITECTURE_DENIAL',strict=g['strict'],new_original_words=0))
 save(out/'profile-rejections.json',rows);return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../vfs-vnode-mount-associate'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='actual insmntque can publish vnode+D8 and insert fresh ordinary/new mount queues using PC-aware Bus accesses and real802CA00 unlock',
  expected='ordinary/new empty and populated queues return with hold/count updates and balanced locks; missing dependencies and corruption retain actual operations/callees',
  comparison='ordered public access/width/value/PC, all applicable RAM including escaped panic fields, architecture events, exact strict and defined pending arguments',
  native_mount_allocation=False,native_PAuth=False,successful_callee_services=0,old_passed_scopes_reexecuted=0))
 k=KC(a.kernel);words,decoded,receipt=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(k))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,raw(c,words,decoded))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=['vnode_mount_associate','page_release','delayed_queue','delayed_work']
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/(n+'.c'))for n in units],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));bind_lib(lib);rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(co,c,load(cp),t))
 checks=dict(status='PASS_REAL_INSMNTQUE_BUS',cases=rows,profile_rejections=profile_rejections(lib,co,inputs),new_original_words=sum(t['instructions']for t in targets),
  native_mount_allocation=False,native_PAuth=False,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 save(co/'checks.json',checks);save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()



