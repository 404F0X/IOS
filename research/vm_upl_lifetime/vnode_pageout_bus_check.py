"""Actual vnode_pageout entry, reference rollback and same-Bus abort boundary."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import vnode_reference_check as vr
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
import object_lock_check as oracle
from early_map_zone_check import section

HERE=Path(__file__).resolve().parent
ENTRY=B+0x84fbd4c;UPL=B+0x16e00000;UBC=B+0x16f00000;ERROR=B+0x17000000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in
  'value stop missing width reads writes actions calls sp vnode upl context thread argument_record error result'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint)]
class Abort(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in
  'value stop missing width reads writes actions upl page work offset work_count mask'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint),('reached_boundary',C.c_uint)]

def raw(c,words,decoded):
 # Reuse the actual per-instruction CPU oracle. Only its bound and pre-fault
 # snapshot metadata change; AUTDA/BLRAA execute on the declared inactive CPU.
 source=inspect.getsource(oracle.original).replace('for _ in range(500):','for _ in range(20000):')
 source=source.replace('initial=frame()','initial=frame();before=initial')
 source=source.replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 source=source.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 ns=dict(vars(oracle));exec(compile(source,__file__+':original-CPU','exec'),ns)
 return ns['original'](c,words,decoded)

def cases(k):
 base=vr.pager_input(k,vr.fresh())
 base.update(entry=ENTRY,initial_q=bytes(512).hex(),initial_nzcv=0x20000000,profile=1,pageout_profile=7,
  software_CPU='Unicorn MAX/CPU3, pauth_active=false; opaque caller returns and serialized LSE',
  native_vnode_or_UPL_allocator=False,native_operation_registration=False,successful_callee_services=0)
 for a,n in[(UPL,0x200),(UBC,0x100),(ERROR,8),(B+0xaba4430,1)]:
  base['blocks'].append(dict(address=a,data=bytes(n).hex()))
 data,proof=section(k,B+0xaba4430,1);put(base,B+0xaba4430,int.from_bytes(data,'little'),1)
 base['cold_declarations'].append(dict(address=hex(B+0xaba4430),data=data.hex(),source=proof,name='trace-enable cold C declaration'))
 for a,v,n in[(ERROR,0xcccccccc,4),(vr.VNODE+0x70,1,2),(vr.VNODE+0x78,UBC,8),(UBC+0x20,0x100000,8)]:put(base,a,v,n)
 base['provenance']+=['new complete vnode_pageout function ABI on virgin same-Bus software vnode/thread/context backing',
  'supplied UPL and pageinfo are explicit caller-owned software inputs; target context/getalways/put execute directly',
  'operation registration is an upstream dependency; no completed ordinal/vector or filesystem return is admitted']
 out=[]
 for name,size,flags,valid_ubc in [
  ('invalid-size-reference-rollback',0,0,True),
  ('invalid-ubc-nocommit-rollback',0x4000,2,False),
  ('invalid-ubc-real-UPL-abort',0x4000,0,False),
  ('default-pager-operation-predecessor',0x4000,0,True),
  ('file-pager-two-dirty-pages',0x8000,8,True)]:
  c=copy.deepcopy(base);c['name']=name;c['registers']=[vr.VNODE,UPL,0,0x80000,size,flags,ERROR]+[0]*23+[vr.RETURN]
  if not valid_ubc:put(c,vr.VNODE+0x70,0,2)
  # Supplied UPL pageinfo for the real dirty-run scan; these are INPUT records.
  if flags&8:
   for index in range(2):put(c,UPL+0x90+index*8,0x101+index,4);put(c,UPL+0x94+index*8,4,4)
  out.append(c)
 return out

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[];children=[]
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
  if kind!=8 or word&~31!=0xd538d080 or'tpidr_el1'not in c['architecture']:
   strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  call=p.contents;calls.append(vr.pl.serial(call))
  if call.target==B+0x80ffd54:
   x=list(call.arguments)+[0]*22+[call.return_pc];r=Abort()
   lib.upl_abort_range_reference(C.byref(bus),call.target,(U*31)(*x),c['sp']-0x100,invoke,None,C.byref(r))
   children.append(vr.pl.serial(r))
   for name in ('value','stop','missing','width','status','returned'):setattr(out.contents,name,getattr(r,name))
   return int(not r.status and r.returned)
  out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target
  strict.append([4,call.target,call.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vfs_vnode_pageout_bus_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],vr.RETURN,c['pageout_profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),accesses=accesses,architecture_events=events,strict=strict,calls=calls,children=children,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def metadata(out):
 rows=[]
 for c in load(out/'inputs.json.gz'):
  if c['name']not in('default-pager-operation-predecessor','file-pager-two-dirty-pages'):continue
  t=load(out/(c['name']+'-target.json.gz'));cells=memory(t['blocks']);record=c['sp']-0x100+0x58
  value=lambda off,n:int.from_bytes(bytes(cells[record+off+j]for j in range(n)),'little')
  actual=[value(off,n)for off,n in [(0,8),(8,8),(0x10,8),(0x18,4),(0x20,8),(0x28,8),(0x30,4),(0x38,8)]]
  expected=[B+0xab316e8,vr.VNODE,UPL,0,0x80000,c['registers'][4],c['registers'][5],vr.TRO]
  assert actual==expected,(c['name'],actual,expected)
  rows.append(dict(name=c['name'],record=hex(record),descriptor=hex(actual[0]),vnode=hex(actual[1]),UPL=hex(actual[2]),
   upl_offset=actual[3],file_offset=actual[4],bytes=actual[5],flags=actual[6],context=hex(actual[7])))
 result=dict(status='PASS_REAL_DEFAULT_AND_DIRTY_RUN_VNOP_ARGUMENTS',records=rows,guest_or_C_executions=0)
 save(out/'metadata-checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../vfs-vnode-pageout'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C')
 a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True);k=KC(a.kernel)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='actual pageout context and inlined getalways can use the real vnode put/unlock, and error abort can enter existing UPL code on the same Bus',
  expected='invalid size/NOCOMMIT return with balanced I/O refs; abort preserves its first real typed-allocation dependency; normal requests reach actual registration or FS dependency',
  native_operation_registration=False,native_allocator=False,successful_callee_services=0,old_passed_scopes_reexecuted=0))
 words,decoded,receipt=vr.source(k,[ENTRY,B+0x8090af4,vr.PUT,B+0x819e554,B+0x819e1b4,B+0x802ca00,B+0x80ffd54])
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 vr.geometry_source(k,out)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(k))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,raw(c,words,decoded))
  t=load(tp);targets.append(t)
 if a.targets_only:
  print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=['vnode_pageout_bus','vnode_reference','page_release','delayed_queue','delayed_work','abort_range','error_completion']
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/(n+'.c'))for n in units],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vfs_vnode_pageout_bus_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.upl_abort_range_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Abort)]
 rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);frame_sp=c['sp']-0x100
  # Escaped VNOP arguments / abort-empty overlap at +58 and remain public.
  private=lambda addr:vr.STACK<=addr<vr.STACK+0x4000 and not frame_sp+0x58<=addr<frame_sp+0x98
  def beats(accesses):return[[m,pc,addr+j,min(8,n-j),d[j*2:(j+min(8,n-j))*2]]for m,pc,addr,n,d in accesses if not private(addr)for j in range(0,n,8)]
  ga,ta=beats(g['accesses']),beats(t['accesses']);difference={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(addr)for addr in gm if not private(addr)and gm[addr]!=tm[addr]]
  save(co/(c['name']+'-difference.json'),dict(accesses=difference,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
  assert not difference,(c['name'],difference)
  assert not ram,(c['name'],ram[:24])
  assert(g['status'],g['result']['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
  assert g['architecture_events']==[{key:value for key,value in event.items()if key!='known'}for event in t['architecture_events']]
  if not t['status']:assert(g['result']['value'],g['result']['returned'])==(t['frame']['x'][0],1)
  value=lambda addr,n:int.from_bytes(bytes(tm[addr+j]for j in range(n)),'little')
  rows.append(dict(name=c['name'],status='PASS_RETURN'if not t['status']else'PASS_EXACT_BOUNDARY',words=t['instructions'],
   reads=sum(r[0]=='r'for r in ga),writes=sum(r[0]=='w'for r in ga),RAM_bytes=sum(not private(addr)for addr in gm),
   stop=hex(t['stop']),strict=t['strict'],return_value=t['frame']['x'][0]if not t['status']else None,
   iocount=value(vr.VNODE+0x64,4),holds=value(vr.VNODE+0xb4,4),mutex=value(vr.VNODE+8,8),preemption=value(vr.THREAD+0x1a8,4),error_out=value(ERROR,4)))
 checks=dict(status='PASS_PAGEOUT_REAL_REFERENCE_AND_ABORT_CHAIN',cases=rows,new_original_words=sum(t['instructions']for t in targets),
  native_allocator=False,native_operation_registration=False,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 save(co/'checks.json',checks);save(out/'checks.json',checks);metadata(out);print(checks)

if __name__=='__main__':main()
