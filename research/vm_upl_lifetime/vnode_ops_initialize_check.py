"""Real ordinal and APFS operation-vector writers; no retained registration RAM."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess,sys
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
for d in ('ane_ap_notify','vm_bootstrap','recovery'):
 sys.path.insert(0,str(HERE.parent/d))
sys.path.insert(0,str(HERE.parents[1]))
from driver_shared_resource import B,KC,RETURN
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory
from zone_submap_producer_check import blocks
from early_map_zone_check import section
from kernelcache_image import format8_members
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import object_lock_check as harness
STACK=0x9200000;SP=STACK+0x3f00;VECTOR=0x9300000
VFE=B+0x16e00000;VFSTAB=VFE+0x1000;APFS_ARRAY=B+0xae13cb8
ORD=B+0x81983a8;ORD_RETURN=B+0x8198414;REG=B+0x81d0408;REG_RETURN=B+0x81d0504
WINDOWS=((0x8198188,0x8198360),(0x81983a8,0x8198414),(0x81d0408,0x81d0504),(0x81d0670,0x81d06ac))
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes numops vectors entries defaults pageout_ordinal pageout_slot pageout_implementation'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def declare_producer_inputs(k,c,vector=VECTOR,vfe=VFE,vfstab=VFSTAB):
 """Add only original image declarations + explicit postallocator raw storage.

 Mutates the recipient's INPUT, never reads another target/finished Bus.
 Existing conflicting bytes are rejected. Returned geometry defines the two
 explicit function-ABI stages; saved pageout CPU need not be changed here.
 """
 cells=memory(c['blocks']);admissions=[];base=B+0x7004000
 fix=format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))
 def admit(a,n,role):
  data,proof=section(k,a,n);data=bytearray(data);used=[]
  for field in sorted({p&~7 for p in range(a,a+n)}&fix.keys()):
   row=fix[field];encoded=row['target'].to_bytes(8,'little')
   for p in range(max(a,field),min(a+n,field+8)):data[p-a]=encoded[p-field]
   used.append(dict(address=hex(field),**row))
  for j,v in enumerate(data):
   if a+j in cells:assert cells[a+j]==v,('live declaration overlap',hex(a+j))
   else:cells[a+j]=v
  admissions.append(dict(address=hex(a),data=bytes(data).hex(),source=proof,fixups=used,role=role))
 def val(a):return int.from_bytes(bytes(cells[a+i]for i in range(8)),'little')
 def table(a,role):
  result=[]
  for i in range(256):
   admit(a+i*8,8,role);v=val(a+i*8)
   if not v:return result
   result.append(v)
  raise ValueError('unbounded declaration table')
 # The global descriptor list determines ordinals; zero output offsets are
 # source initializers, not the lost AB31xxx registration overlay.
 opdescs=table(B+0xab30a40,'target vfs_op_descs static pointer array')
 for op in opdescs:admit(op,0x28,'actual vnodeop descriptor compile-time initializer')
 builtins=table(B+0xab30740,'target builtin vfs_opv_descs')
 for desc in builtins:
  admit(desc,16,'builtin vnodeopv descriptor');admit(val(desc),8,'builtin vector pointer initial declaration')
 admit(B+0xab86b50,4,'vfs_opv_numops output C storage')
 # APFS A714C18 MOV W8,#6 / A714C1C STR W8,[SP,#20]
 # produces vfe_vopcnt; this counted array has no terminating NULL.
 count_word=int.from_bytes(k.word(B+0xa714c18)[0],'little')
 assert count_word&0xff80001f==0x52800008
 count=(count_word>>5)&0xffff
 apfs=[]
 for i in range(count):
  admit(APFS_ARRAY+i*8,8,'APFS opv array counted by original A714C18 MOV');apfs.append(val(APFS_ARRAY+i*8))
 implementations=[]
 for desc in apfs:
  admit(desc,16,'actual APFS vnodeopv descriptor');admit(val(desc),8,'actual APFS vector pointer declaration')
  ops=val(desc+8)
  for j in range(256):
   admit(ops+j*16,16,'actual APFS operation descriptor/implementation entries')
   op=val(ops+j*16)
   if not op:break
   admit(op,0x28,'referenced descriptor original initializer')
   if op==B+0xab316e8:implementations.append(dict(opv=hex(desc),entry=hex(ops+j*16),target=hex(val(ops+j*16+8))))
  else:raise ValueError('unterminated APFS operations')
 active=sum(not(cells[o+0x12]&1)for o in opdescs)
 def storage(a,data,role):
  assert not any(a+j in cells for j in range(len(data))),('new ABI storage overlap',role,hex(a))
  cells.update(enumerate(data,a));admissions.append(dict(address=hex(a),data=data.hex(),role=role,source='explicit postallocator/internal function ABI; native allocator not supplied'))
 storage(vector,bytes(len(apfs)*active*8),'raw zeroed kalloc vector storage, no completed operation slots')
 data=bytearray(0x40);data[:8]=(B+0x7f6a1d8).to_bytes(8,'little');data[8:12]=count.to_bytes(4,'little');data[0x10:0x18]=APFS_ARRAY.to_bytes(8,'little');storage(vfe,data,'vfs_fsentry argument carrier with actual APFS array pointer/count from A714C0C..A714C30')
 storage(vfstab,bytes(0x60),'raw new vfstable output storage')
 c['blocks']=blocks(cells);c.setdefault('admissions',[]).extend(admissions)
 geometry=dict(vector=vector,vfe=vfe,vfstab=vfstab,desccount=len(apfs),storage_numops=active,array=APFS_ARRAY,
  loader='target format8 membership and canonical target decode; explicit PAuth-inactive loader ABI, no native authentication',native_vnode_allocator=False,source_pageout_entries=implementations)
 c['vnode_ops_geometry']=geometry
 return geometry

def stage_abi(c,entry):
 """Independent ABI register carrier, derived only from declared geometry."""
 g=c['vnode_ops_geometry'];x=[0]*31
 if entry==REG:
  x[0]=g['vector'];x[19]=g['vfstab'];x[21]=g['vfe'];x[22]=g['desccount'];x[23]=B+0xab86000;x[24]=g['desccount']*g['storage_numops'];x[30]=REG_RETURN
 elif entry==ORD:x[30]=ORD_RETURN
 elif entry==B+0x8198188:x[30]=RETURN
 else:raise ValueError(hex(entry))
 return dict(entry=entry,registers=x,sp=SP,stop_pc=x[30])

def bind(k):
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in WINDOWS:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 return words,decoded

def original(c,w,d):
 text=inspect.getsource(harness.original).replace('for _ in range(500):','for _ in range(50000):')
 scope=dict(vars(harness));exec(compile(text,__file__+':new-opv-original','exec'),scope)
 return scope['original'](c,w,d)

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[]
 @Read
 def rd(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def wr(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def act(_,kind,pc,w,out):strict.append([3,pc,w,0]);return 0
 bus=Bus(None,rd,rd,wr,act);r=Result()
 lib.vm_vnode_ops_initialize_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['stop_pc'],C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(result=plain(r),blocks=blocks(cells),accesses=accesses,strict=strict,architecture_events=[])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vfs-vnode-ops-initialize'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual op-init can produce descriptor ordinals and actual APFS declarations can fill operation vectors via the real postallocator registration writer',expected='derive pageout ordinal/slot/target from static image and real writer; keep permanent allocator strict',native_vnode_allocator=False,old_scopes_reexecuted=0,completed_vector_input=False))
 k=KC(a.kernel);w,d=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',dict(words=[[pc,x.hex(),*d[pc]]for pc,x in sorted(w.items())],windows=WINDOWS,version='21G93 XNU10063.142.1~1',public_baseline='vfs_init.c158/249;kpi_vfs.c1040..1115;vnode_if.c'))
 ip=out/'producer-input.json.gz'
 if not ip.exists():
  c=dict(name='source-declarations-ordinal-producer',blocks=[dict(address=STACK,data=bytes(0x4000).hex())],initial_q=bytes(512).hex(),initial_nzcv=0,architecture={},profile=1,private_ranges=[[STACK,STACK+0x4000]],admissions=[])
  declare_producer_inputs(k,c);c.update(stage_abi(c,ORD));compressed(ip,c)
 initial=load(ip);inputs=[];targets={}
 for name,entry in [('ordinals',ORD),('builtin-permanent-allocator',B+0x8198188),('apfs-registration',REG)]:
  inp=out/(name+'-input.json.gz');tp=out/(name+'-target.json.gz')
  if not inp.exists():
   c=copy.deepcopy(initial)
   if entry!=ORD:c['blocks']=copy.deepcopy(targets['ordinals']['blocks'])
   c.update(stage_abi(c,entry),name=name);compressed(inp,c)
  c=load(inp)
  if not tp.exists():compressed(tp,original(c,w,d))
  inputs.append(c);targets[name]=load(tp)
 if a.targets_only:print([(c['name'],targets[c['name']]['instructions'],targets[c['name']]['strict'])for c in inputs]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'vnode_ops_initialize.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_vnode_ops_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(Result)]
 rows=[]
 for c in inputs:
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  got=load(cp);t=targets[c['name']];private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges']);ga=[x for x in got['accesses']if not private(x[2])];ta=[x for x in t['accesses']if not private(x[2])];gm,tm=memory(got['blocks']),memory(t['blocks']);diff=[hex(a)for a,v in gm.items()if not private(a)and tm[a]!=v];j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  save(co/(c['name']+'-difference.json'),dict(index=j,C=ga[max(0,j-3):j+8],original=ta[max(0,j-3):j+8],counts=[len(ga),len(ta)],RAM=diff[:12],Cstrict=got['strict'],strict=t['strict']))
  assert ga==ta and not diff and got['strict']==t['strict'],c['name']
  assert got['architecture_events']==t['architecture_events']and not t['Device']
  r=got['result'];assert(r['status'],r['stop'])==(t['status'],t['stop'])
  rows.append(dict(name=c['name'],instructions=t['instructions'],status='PASS',result=r,ordered_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm)))
 checks=dict(status='PASS_VNODE_ORDINAL_AND_APFS_VECTOR_WRITERS',new_original_words=sum(x['instructions']for x in rows),cases=rows,native_vnode_allocator=False,old_scopes_reexecuted=0)
 save(out/'checks.json',checks);print(checks)
 final=targets['apfs-registration'];compressed(out/'checkpoint.json.gz',dict(frame=final['frame'],blocks=final['blocks'],architecture=initial['architecture'],vnode_ops_geometry=initial['vnode_ops_geometry'],native_vnode_allocator=False,stage_boundary='81D0504 before vfstable_add; full vfs_fsadd not returned'))
if __name__=='__main__':main()
