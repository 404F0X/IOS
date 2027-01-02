"""Actual mount label template, readonly allocation and protected-copy path."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import vnode_pageout_bus_check as base
from vnode_pageout_bus_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put,vr
import thread_ro_initialize_check as ro
from early_map_zone_check import section
from early_map_inventory_check import replay_read_proof
import object_lock_check as oracle

HERE=Path(__file__).resolve().parent
ENTRY=B+0x8707c90;ALLOC=B+0x808de5c;POST=B+0x8707cd8;LABEL=B+0x17700000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions calls sp owner setup label source zone stats flags'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def raw(c,w,d):
 text=inspect.getsource(oracle.original).replace('for _ in range(500):','for _ in range(20000):')
 text=text.replace('initial=frame()','initial=frame();before=initial')
 text=text.replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 text=text.replace("if pc==c['registers'][30]:break","if pc==c['method_return']:break")
 text=text.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 ns=dict(vars(oracle));exec(compile(text,__file__+':precise-original','exec'),ns)
 return ns['original'](c,w,d)

def source(k):
 w,d,receipt=ro.source(k)
 for entry in (ENTRY,ro.STACK_INIT,B+0x870136c):
  nw,nd,part=vr.source(k,[entry]);w.update(nw);d.update(nd)
 return w,d,dict(words=[[pc,data.hex(),*d[pc]]for pc,data in sorted(w.items())],
  target='21G93 / XNU10063.142.1~1',source='security/mac_label.c:73..94; existing actual readonly-source validator',
  exact_return_cap='method_return is independent of live X30 for interior/callee Frames')

def initial(k,parent):
 old=load(parent/'raw-initialize-pending-label-input.json.gz')
 target=load(parent/'raw-initialize-pending-label-target.json.gz');f=target['frame']
 assert f['pc']==ENTRY
 c=copy.deepcopy(old);c.update(name='actual-mount-label-allocator-binding',entry=ENTRY,registers=f['x'],
  sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=target['blocks'],method_return=f['x'][30],
  escaped_ranges=[[f['sp']-0x50,f['sp']-0x30]],private_ranges=old['mount_initialize_geometry']['private_ranges'],
  ancestor=str(parent/'raw-initialize-pending-label-target.json.gz'),new_RAM='only original empty_label constant',new_CPU=0)
 data,proof=section(k,B+0x7045cc8,32)
 assert not any(B+0x7045cc8+j in memory(c['blocks'])for j in range(32))
 c['blocks'].append(dict(address=B+0x7045cc8,data=data.hex()))
 c['empty_label_declaration']=dict(address=hex(B+0x7045cc8),data=data.hex(),source=proof)
 c['provenance']+=['exact retained mount->MAC callee Frame and Bus; no mount prefix reexecution',
  'empty_label template is original readonly KC data; actual MAC instructions publish the owner later']
 return c

def derive(c,t,post=False):
 f=t['frame'];assert f['pc']==ALLOC
 n=copy.deepcopy(c);n.update(name='native-label-zone4-stats'if not post else'owned-label-postallocator-missing-stack-size',
  entry=ALLOC,registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
  blocks=copy.deepcopy(t['blocks']),method_return=f['x'][30],new_RAM=0,new_CPU=0)
 if post:
  n['entry']=POST;n['registers'][0]=LABEL;n['method_return']=c['method_return']
  n['blocks'].append(dict(address=LABEL,data=(b'\xcc'*32).hex()))
  n['postallocator_ABI']=dict(kind='independent interior ABI; allocator remains pending in the native branch',
   entry=hex(POST),raw_RO_storage=hex(LABEL),bytes=32,initial='CC',allocator_success_service=False,
   actual_parent_callee_Frame=True,changed_registers=['X0=caller-declared raw storage'],RO_contents_initialized=False)
 return n

def stack_input(c):
 n=copy.deepcopy(c);n['name']='owned-label-after-earlier-real-stack-init'
 cells=memory(n['blocks'])
 for addr,size in [(ro.PRODUCER_STACK,0x4000),(B+0x7a8cb00,8),(B+0x79d2f80,16),(B+0x7ad5568,8),(ro.SOFTWARE_BOOT,0x6d)]:
  assert not any(addr+j in cells for j in range(size)),hex(addr)
  n['blocks'].append(dict(address=addr,data=(b'\xcc'*size).hex()))
  cells.update((addr+j,0xcc)for j in range(size))
 put(n,B+0x7ad5568,ro.SOFTWARE_BOOT);put(n,ro.SOFTWARE_BOOT+0x6c,0,1)
 n['stack_producer_ABI']=dict(entry=ro.STACK_INIT,sp=ro.PRODUCER_SP,registers=[0]*30+[0x110000],
  method_return=0x110000,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)
 n['private_ranges']+=[[ro.PRODUCER_STACK,ro.PRODUCER_STACK+0x4000]]
 n['provenance']+=['independent empty-command-line software boot policy; stack_init actually produces runtime stack size',
  'the native zone4 allocation remains pending; this owned postallocator ABI must still enter actual protected mutation']
 return n

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];results=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action)
 if 'stack_producer_ABI'in c:
  a=c['stack_producer_ABI'];r=ro.Result()
  lib.vm_thread_ro_stack_initialize_reference(C.byref(bus),a['sp'],a['method_return'],C.byref(r))
  results.append(vr.pl.serial(r));assert not r.status and r.returned
 r=Result();lib.vfs_mac_label_initialize_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['method_return'],7,invoke,None,C.byref(r))
 results.append(vr.pl.serial(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),producer_results=results,calls=calls,
  strict=strict,accesses=accesses,architecture_events=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,targets,g,out):
 def private(a):
  if any(lo<=a<hi for lo,hi in c['escaped_ranges']):return False
  return any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ga=beats(g['accesses']);ta=beats([r for t in targets for r in t['accesses']]);last=targets[-1]
 delta={}
 if ga!=ta:
  i=next((i for i,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  delta=dict(index=i,C=ga[max(0,i-2):i+7],original=ta[max(0,i-2):i+7],counts=[len(ga),len(ta)])
 gm,tm=memory(g['blocks']),memory(last['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
 save(out/(c['name']+'-difference.json'),dict(accesses=delta,RAM=ram[:24],C=g['result'],original_strict=last['strict']))
 assert not delta and not ram,(c['name'],delta,ram[:24])
 assert(g['status'],g['stop'],g['strict'])==(last['status'],last['stop'],last['strict'])
 assert not g['architecture_events']and all(not t['architecture_events']for t in targets)
 if 'postallocator_ABI'in c:assert all(tm[LABEL+j]==0xcc for j in range(32)),'RO element changed before protected copy'
 pending=g['result']['pending']
 if last['pending']:
  actual=last['pending'][-1];assert all(pending[k]==actual[k]for k in('pc','target','return_pc'))
  for j in range(8):
   if pending['defined_argument_mask']&(1<<j):assert pending['arguments'][j]==actual['arguments'][j]
 return dict(name=c['name'],status='PASS_EXACT_DEPENDENCY',composed_words=sum(t['instructions']for t in targets),
  new_original_words=sum(t['instructions']for t in targets if not t.get('cached_original_prefix')),
  ordered_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm),stop=hex(last['stop']),strict=last['strict'],
  escaped_template_compared=True,RO_storage_modified=False,allocator_success_services=0)

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--parent',type=Path,default=Path('../../vfs-mount-initialize'))
 p.add_argument('--stack-parent',type=Path,default=Path('../../thread-ro-initialize/stack-producer'))
 p.add_argument('--output',type=Path,default=Path('../../mac-label-initialize'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=True);k=KC(a.kernel);w,d,receipt=source(k)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real MAC label code produces an owned32B template, needs real zone4 allocation and cannot update its RO result before actual source validation and libsptm state',
  expected='zone4 stats AB61248; stack validator7A8CB00; after actual stack_init, libsptm7AD6468',
  explicit_postallocator_ABI=True,successful_callee_services=0,native_mount_creation=False))
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 rows=[];cases=[];targets=[]
 ip=out/'01-mount-label-input.json.gz';tp=out/'01-mount-label-target.json.gz'
 if not ip.exists():compressed(ip,initial(k,a.parent))
 c=load(ip);first_words={pc:v for pc,v in w.items()if ENTRY<=pc<B+0x8707d54}
 if not tp.exists():compressed(tp,raw(c,first_words,d))
 first=load(tp);cases.append(c);targets.append([first])
 for index,post in [(2,False),(3,True)]:
  ip=out/(f'{index:02d}-input.json.gz');tp=out/(f'{index:02d}-target.json.gz')
  if not ip.exists():compressed(ip,derive(c,first,post))
  inp=load(ip)
  if not tp.exists():compressed(tp,raw(inp,w,d))
  cases.append(inp);targets.append([load(tp)])
 ip=out/'04-input.json.gz'
 if not ip.exists():compressed(ip,stack_input(cases[2]))
 inp=load(ip);sip=out/'04-stack-producer-input.json.gz';stp=out/'04-stack-producer-target.json.gz'
 if not sip.exists():s=copy.deepcopy(inp);s.update(inp['stack_producer_ABI']);compressed(sip,s)
 s=load(sip)
 if not stp.exists():
  old=load(a.stack_parent/'03-stack-init-input.json.gz');t=load(a.stack_parent/'03-stack-init-target.json.gz')
  for field in ('entry','sp','registers','initial_q','initial_nzcv'):assert s[field]==old[field],field
  assert not t['status']and not t['architecture_events']
  count=replay_read_proof(s,t['accesses']);t=copy.deepcopy(t);t['blocks']=s['blocks'];t['cached_original_prefix']=True
  save(out/'04-stack-read-proof.json',dict(passed=True,ordered_accesses=count,unchanged_entry_CPU_ABI=True,old_original_words_reexecuted=0));compressed(stp,t)
 stack=load(stp);pp=out/'04-after-stack-input.json.gz';pt=out/'04-after-stack-target.json.gz'
 if not pp.exists():n=copy.deepcopy(inp);n['blocks']=stack['blocks'];compressed(pp,n)
 if not pt.exists():compressed(pt,raw(load(pp),w,d))
 cases.append(inp);targets.append([stack,load(pt)])
 if a.targets_only:print([dict(name=c['name'],words=sum(t['instructions']for t in ts),new_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),strict=ts[-1]['strict'])for c,ts in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'mac_label_initialize.c'),str(HERE/'thread_ro_initialize.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vfs_mac_label_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_thread_ro_stack_initialize_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(ro.Result)]
 for c,ts in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,ts,load(cp),co))
 checks=dict(status='PASS_MAC_LABEL_TO_ZONE_AND_PROTECTED_COPY_DEPENDENCIES',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),
  native_zone4_allocation=False,native_RO_update=False,complete_mount_constructor=False)
 save(out/'checks.json',checks);save(co/'checks.json',checks)
 last=targets[-1][-1];compressed(out/'checkpoint.json.gz',dict(frame=last['frame'],strict_before_frame=last['strict_before_frame'],blocks=last['blocks'],
  checks=checks,retained_native_allocator='02-target.json.gz',postallocator_ABI=cases[-1]['postallocator_ABI'],
  readonly_template_source='actual MAC empty_label loads and owner store; independent raw RO storage remains CC'))
 print(checks)
if __name__=='__main__':main()
