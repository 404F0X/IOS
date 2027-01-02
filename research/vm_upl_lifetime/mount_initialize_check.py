"""Raw rootmount INPUT -> actual initialization -> partial MAC-label boundary."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import vnode_pageout_registered_check as registered
import vnode_pageout_bus_check as base
from vnode_pageout_bus_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put,vr
from early_map_zone_check import section
HERE=Path(__file__).resolve().parent
ENTRY=B+0x81a222c;BOUNDARY=B+0x81a2370
MOUNT=B+0x17600000;VFSTABLE=B+0x17610000;DEVNAME=B+0x17611000;OPS=B+0x17612000
STACK=0x9600000;SP=STACK+0x3e00
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions calls sp mount vfstable devname thread'.split()]+[('status',C.c_uint),('returned',C.c_uint),('reached_boundary',C.c_uint)]

def declare_inputs(k,c,*,mount=MOUNT,stack=STACK):
 """Append virgin storage and explicit software vfstable function inputs."""
 def add(a,data):
  assert not any(max(a,b['address'])<min(a+len(data),b['address']+len(bytes.fromhex(b['data'])))for b in c['blocks']),hex(a)
  c['blocks'].append(dict(address=a,data=data.hex()))
 for a,n in[(mount,0xa20),(VFSTABLE,0x48),(DEVNAME,0x100),(OPS,0x100),(stack,0x4000)]:add(a,bytes(n))
 for a,v,n in[(VFSTABLE,OPS,8),(VFSTABLE+0x20,0x200080,4)]:put(c,a,v,n)
 for a,data in[(VFSTABLE+8,b'apfs\0'),(DEVNAME,b'root_device\0')]:
  for j,v in enumerate(data):put(c,a+j,v,1)
 # Target cold image data, not inherited mount/lock completion or PAC tokens.
 cold=[]
 for a,n in[(B+0x700ed90,32),(B+0x700dbf0,8),(B+0x700da10,8),(B+0x7a67044,4),
             (B+0xab41b24,0x18),(B+0xab86a88,16),(B+0x7fc6800,32)]:
  data,proof=section(k,a,n);add(a,data);cold.append(dict(address=hex(a),data=data.hex(),source=proof))
 g=dict(mount=mount,vfstable=VFSTABLE,devname=DEVNAME,ops=OPS,stack=stack,sp=stack+(SP-STACK),private_ranges=[[stack,stack+0x4000]],
        storage='raw zero 0xa20-byte explicit allocation INPUT',vfstable_scope='software function-ABI carrier: raw ops pointer, name, flags; no complete native registration',cold_declarations=cold)
 c['mount_initialize_geometry']=g;c['provenance']+=['raw zero mount storage and independent mount stack; no constructor writes supplied',
  'explicit software vfstable/name/devname carrier; default locks/queues/flags are produced by actual rootmount instructions']
 return g

def stage_abi(c,boundary=BOUNDARY):
 g=c['mount_initialize_geometry'];x=[0]*31;x[0]=g['mount'];x[20]=g['devname'];x[21]=g['vfstable'];x[29]=g['sp']+0x30;x[30]=boundary or vr.RETURN
 return dict(entry=ENTRY,registers=x,sp=g['sp'],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,boundary_pc=boundary,profile=1,mount_profile=7)

def bind(k):
 # Complete actual function-start scopes; unknown label allocator is a pending
 # callee, never an injected success. CPU executes all inactive-PAuth opcodes.
 return vr.source(k,[ENTRY,B+0x8198a0c,B+0x81a20ac,B+0x802dcbc,B+0x802ca00,
                      B+0x8125fcc,B+0x7fc68c0,B+0x7fc0a50])

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  if kind!=8 or word&~31!=0xd538d080 or 'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vfs_mount_initialize_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],c['registers'][30],c['boundary_pc'],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),strict=strict,calls=calls,accesses=accesses,architecture_events=events,Device=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vfs-mount-initialize'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True)
 ep=out/'experiment.json'
 if not ep.exists():save(ep,dict(hypothesis='actual root postallocator defaults, lock initialization, vfs_busy and queue/flags/string writers can produce mount input on the virgin registered-pageout Bus',
  expected='partial boundary 81A2370 before MAC-label allocation; boundary0 stops at real unknown label allocator8707C90; no supplied mount completion',
  reject='any ordered nonprivate access/RAM/architecture/strict disagreement',native_mount_allocation=False,native_label_allocation=False,profile='7: serial LSE, inactive PAuth, opaque caller return',old_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,src=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():
  c=registered.initial_inputs(k)[0];declare_inputs(k,c);c.update(stage_abi(c));c['name']='raw-initialize-to-label-boundary'
  pending=copy.deepcopy(c);pending.update(stage_abi(c,0));pending['name']='raw-initialize-pending-label'
  missing=copy.deepcopy(c);missing['name']='raw-initialize-missing-vfstable-flags'
  for b in missing['blocks']:
   if b['address']==VFSTABLE:b['data']=b['data'][:0x20*2]
  compressed(ip,[c,pending,missing])
 inputs=load(ip);targets=[]
 for c in inputs:
  cp=out/(c['name']+'-input.json.gz');tp=out/(c['name']+'-target.json.gz')
  if not cp.exists():compressed(cp,c)
  if not tp.exists():compressed(tp,base.raw(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=['mount_initialize','page_release','delayed_queue','delayed_work']
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/(n+'.c'))for n in units],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vfs_mount_initialize_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);ranges=c['mount_initialize_geometry']['private_ranges'];private=lambda a:any(lo<=a<hi for lo,hi in ranges)
  def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
  ga,ta=beats(g['accesses']),beats(t['accesses']);difference={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
  save(co/(c['name']+'-difference.json'),dict(accesses=difference,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
  assert not difference and not ram,(c['name'],difference,ram[:24])
  assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
  assert g['architecture_events']==[{key:value for key,value in e.items()if key!='known'}for e in t['architecture_events']]
  if c['boundary_pc']and not t['status']:assert g['result']['reached_boundary']and not g['result']['returned']
  if g['calls']:
   ccall=g['calls'][-1];tcall=t['pending'][-1];assert all(ccall[n]==tcall[n]for n in('pc','target','return_pc'))
   for j in range(8):
    if ccall['defined_argument_mask']&(1<<j):assert ccall['arguments'][j]==tcall['arguments'][j]
  rows.append(dict(name=c['name'],status='PASS_PARTIAL_BOUNDARY'if not t['status']else'PASS_EXACT_DEPENDENCY',words=t['instructions'],ordered_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm),stop=hex(t['stop']),strict=t['strict']))
 checks=dict(status='PASS_RAW_MOUNT_INITIALIZATION',cases=rows,native_mount_allocation=False,native_label_allocation=False,complete_constructor=False,old_scopes_reexecuted=0)
 save(co/'checks.json',checks);save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()

