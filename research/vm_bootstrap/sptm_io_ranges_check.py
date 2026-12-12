"""Real SPTM DT IO-table query/validation and post-allocation copy fragments."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'));sys.path.insert(0,str(HERE.parents[1]))
import vnode_reference_check as vr
import secure_dt_check as adt
import sptm_debug_header_check as debug
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
from arm_vm_layout_check import original
B=debug.B;ENTRY=B+0x8a004;POST=B+0x8a0f8;ALLOCATE=B+0x87334;SORT=B+0x6d014;FALLTHROUGH=B+0x8a3e0
DT=0x1b00000;WRAPPER=0x1b80000;DEST=0x1ba0000;STACK=0xa200000;SP=STACK+0x3e00;RETURN=0x110000
PHYS=0x3000000000;ALLOCATED=PHYS+128*0x4000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions source source_bytes io_ranges io_count'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k_or_files=None):
 w,d,receipt=debug.bind(k_or_files);im=debug.files(k_or_files)['sptm'];cs=vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM)
 ranges=[(ENTRY,B+0x8a234),(B+0x72440,B+0x726a0),(B+0x727c4,B+0x72844),(B+0x8ac68,B+0x8acd8),(B+0x8adf8,B+0x8ae04),(B+0x8af2c,B+0x8af44),(B+0x8af70,B+0x8afa4)]
 extra=[]
 for lo,hi in ranges:
  data,proof=im.read(lo,hi-lo);extra.append(dict(entry=lo,end=hi,source=proof))
  for i in cs.disasm(data,lo):
   word=data[i.address-lo:i.address-lo+4];w[i.address]=word;d[i.address]=(i.mnemonic,i.op_str)
   if i.address-B in debug.DT_WORDS:assert int.from_bytes(word,'little')==debug.DT_WORDS[i.address-B][0],hex(i.address)
 receipt.update(io_ranges=extra,words=[[pc,word.hex(),*d[pc]]for pc,word in sorted(w.items())],unimplemented_real_callees=[ALLOCATE,SORT,B+0x8d558,B+0x94a84])
 return w,d,receipt

def template_tree():
 from research.sptm_startup_memory.device_tree import project_template
 p=Path('../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload');blob,changes,nodes=project_template(p.read_bytes())
 assert len(nodes['/device-tree/defaults']['pmap-io-ranges'])==88*24
 return blob,dict(file=str(p),file_offset=0,immutable_source=True,projection='explicit loader projection: clear only property length bit31',changes=changes,original_bytes=p.stat().st_size)

def software_tree(bad=False):
 rows=struct.pack('<QQIIQQII',0x200000001 if bad else 0x200000000,0x4000,0x12,0x41424344,0x200008000,0x8000,0x34,0x45464748)
 unused=adt.encode_node({'name':b'unused\0'},[adt.encode_node({'name':b'grandchild\0','opaque':b'abcdef'})])
 defaults=adt.encode_node({'name':b'defaults\0','pmap-io-ranges':rows})
 return adt.encode_node({'name':b'device-tree\0'},[unused,defaults])

def declare_inputs(k_or_files,c,*,tree=None,template=False,tree_address=DT,wrapper=WRAPPER,stack=STACK,physical_start=PHYS,physical_end=PHYS+0x400000,post_allocation=False,post_count=None,allocated_pa=ALLOCATED,destination=DEST):
 im=debug.files(k_or_files)['sptm'];c.setdefault('blocks',[]);c.setdefault('source_blocks',[]);c.setdefault('private_ranges',[])
 def add(a,data,role,proof=None):
  if proof and proof.get('immutable_source'):
   for b in c['blocks']:
    lo=max(a,b['address']);hi=min(a+len(data),b['address']+len(b['data'])//2)
    if lo<hi:assert bytes.fromhex(b['data'][(lo-b['address'])*2:(hi-b['address'])*2])==data[lo-a:hi-a],('immutable overlap',hex(lo),role)
  missing=[(a,a+len(data))]
  for b in c['blocks']:
   lo=b['address'];hi=lo+len(b['data'])//2;missing=[q for x,y in missing for q in ([(x,min(y,lo))]if x<lo else[])+([(max(x,hi),y)]if y>hi else[])if q[0]<q[1]]
  for lo,hi in missing:c['blocks'].append(dict(address=lo,data=data[lo-a:hi-a].hex()))
  c['source_blocks'].append(dict(address=a,bytes=len(data),role=role,source=proof))
 def source(a,n,role):data,proof=im.read(a,n);add(a,data,role,proof)
 proof=None
 if tree is None:tree,proof=template_tree()if template else(software_tree(),None)
 tree=bytes(tree);add(tree_address,tree,'raw whole ADT rooted at device-tree; full wrapper extent',proof)
 add(wrapper,struct.pack('<QQ',tree_address,len(tree)),'explicit software function-ABI DT region wrapper')
 add(B+0x5bb40,struct.pack('<QQ',physical_start,physical_end),'explicit software managed physical interval input')
 add(B+0x59130,bytes([0xcc])*8,'raw IO-pointer output storage')
 add(B+0x59138,struct.pack('<I',post_count if post_allocation and post_count is not None else(88 if template else 2))if post_allocation else bytes([0xcc])*4,'explicit post-entry software count input'if post_allocation else'raw IO-count output storage')
 add(stack,bytes([0xcc])*0x4000,'private caller and recursive lookup stack')
 for a,n,role in[(B+0x9a40,0x30,'original name literal/vector windows'),(B+0xc630,0x40,'original pmap-io-ranges name/vector windows'),(B+0xd280,0x30,'original /defaults path/vector windows'),(B+0xfb40,8,'original stack guard value'),(B+0x6be00,16,'original strcmp lane-index vector'),(B+0x9c000,4,'original strcmp scalar configuration')]:source(a,n,role)
 if post_allocation:
  add(B+0xa53f8,struct.pack('<Q',0x100),'explicit post-entry software translation-mode input')
  add(B+0xa5a58,struct.pack('<I',1),'explicit post-entry translation row count')
  add(B+0xa5a60,struct.pack('<QQI4x',allocated_pa,destination,1),'explicit post-entry PA/VA/page-count row')
  add(destination,bytes([0xa5])*0x4000,'raw post-entry destination storage; allocation remains a separate producer')
 g=dict(tree=tree_address,tree_bytes=len(tree),wrapper=wrapper,sp=stack+0x3e00,fp=stack+0x3ed0,destination=destination,allocated_pa=allocated_pa,private_ranges=[[stack,stack+0x4000]],post_allocation=post_allocation)
 c['sptm_io_geometry']=g;c['private_ranges'].extend(g['private_ranges']);return g

def abi(c,entry=ENTRY,*,physical=None):
 g=c['sptm_io_geometry'];x=[0x23450000+j for j in range(31)];x[21]=B+0xa5000;x[22]=g['wrapper'];x[24]=B+0xa53f8;x[20]=B+0x59000;x[27]=B+0x59000;x[29]=g['fp'];x[30]=RETURN
 if entry==POST:x[0]=g['allocated_pa']if physical is None else physical
 return dict(entry=entry,registers=x,sp=g['sp'],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,stop_pc=FALLTHROUGH)

def fixture(k_or_files=None,*,template=False,tree=None,post_allocation=False,**kwargs):
 c=dict(blocks=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,private_ranges=[],successful_callee_services=0,native_boot_admission=False,native_loader_handoff=False,
  source_domain='SPTM21G101 independent software component ABI; raw DT/globals/storage, no imported LAB inventory',software_CPU='Unicorn MAX CPU3; PAuth inactive, opaque return; serialized same backing Bus')
 declare_inputs(k_or_files,c,tree=tree,template=template,post_allocation=post_allocation,**kwargs);c.update(abi(c,POST if post_allocation else ENTRY));return c

def inputs(k_or_files=None):
 cases=[]
 for name,kw in [('firmware-88-row-query',dict(template=True)),('software-two-row-query',{}),('software-unaligned-row',dict(tree=software_tree(True))),('software-two-row-post-allocation',dict(post_allocation=True)),('firmware-88-row-post-allocation',dict(template=True,post_allocation=True))]:
  c=fixture(k_or_files,**kw);c['name']=name;cases.append(c)
 missing=copy.deepcopy(cases[1]);missing['name']='missing-managed-physical-start';a=B+0x5bb40
 for b in missing['blocks']:
  if b['address']==a:b['address']+=8;b['data']=b['data'][16:];break
 cases.append(missing)
 missing=copy.deepcopy(cases[3]);missing['name']='missing-post-translation-row';missing['blocks']=[b for b in missing['blocks']if b['address']!=B+0xa5a60];cases.append(missing)
 return cases

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[]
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
 def invoke(_,p,out):calls.append(vr.pl.serial(p.contents));return 0
 bus=Bus(None,read,read,write,action);r=Result();lib.vm_sptm_io_ranges_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),strict=strict,pending=[vr.pl.serial(r.pending)]if r.pending.target else[],calls=calls,accesses=accesses,architecture_events=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-io-ranges'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C2');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real72440/726A0 and original IO validation produce59138 and pending87334; independent explicit8A0F8 ABI performs actual translation/requery/copy before pending6D014',expected='88 original template rows and2 software rows; bad row diagnostic; missing input preserves exact prior writes',reject='public ordered accesses, applicableRAM, strict/pending or architecture disagreement',native_boot_admission=False,successful_callee_services=0,old_passed_scopes_reexecuted=0))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs(a.firmware))
 cases=load(ip);targets=[]
 for c in cases:
  pp=out/(c['name']+'-input.json.gz');tp=out/(c['name']+'-target.json.gz')
  if not pp.exists():compressed(pp,c)
  if not tp.exists():compressed(tp,original(load(pp),w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],pending=t['pending'])for c,t in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_io_ranges.c'),str(HERE/'sptm_debug_header.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_io_ranges_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];checks=[]
 for c,t in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
  def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
  ga,ta=beats(g['accesses']),beats(t['accesses']);diff={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));diff=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
  save(co/(c['name']+'-difference.json'),dict(accesses=diff,RAM=ram[:24],C_result=g['result'],original_strict=t['strict'],original_pending=t['pending']))
  assert not diff and not ram,(c['name'],diff,ram[:24]);assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
  assert not g['calls']and len(g['pending'])==len(t['pending'])
  for call,raw in zip(g['pending'],t['pending']):
   assert all(call[n]==raw[n]for n in('pc','target','return_pc'))and all(call['arguments'][j]==raw['arguments'][j]for j in range(8)if call['defined_argument_mask']>>j&1),(c['name'],call,raw)
   assert g['result']['value']==t['frame']['x'][0]
  assert g['architecture_events']==t['architecture_events']==[]
  checks.append(dict(name=c['name'],status='PASS_REAL_PENDING'if t['pending']else'PASS_STRICT_OR_BOUNDARY',new_original_words=t['instructions'],ordered_public_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm),stop=hex(t['stop']),strict=t['strict'],pending=t['pending']))
 result=dict(status='PASS_REAL_SPTM_IO_RANGES',cases=checks,native_boot_admission=False,successful_callee_services=0,old_passed_scopes_reexecuted=0);save(out/'checks.json',result);save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
