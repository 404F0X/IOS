"""Actual SPTM loader debug-header and Args+60 writers; new software Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'));sys.path.insert(0,str(HERE.parents[1]))
import vnode_reference_check as vr
import secure_dt_check as adt
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from arm_vm_layout_check import original
from early_map_inventory_check import replay_read_proof
from research.sptm_startup_memory.dt_words import WORDS as DT_WORDS
B=0xfffffff027000000;REGIONS=B+0x890a8;BOUNDARY=B+0x89384;PUBLISH=B+0x75e6c;PUBLISH_END=B+0x75e78
PROPERTY=B+0x726a0;REQUIRED=B+0x72858;STRCMP=B+0x6be10;DEBUG=B+0x65000
ARGS=0x9a01000;NODE=0x1950000;WRAPPER=0x1960000;STACK=0x9f00000;SP=STACK+0x3e00;RETURN=0x110000
FLAGS=B+0xa53f8;ROWS=B+0xa5a60;COUNT=B+0xa5a58
SPTM_HEADER=B+0x4000;TXM_HEADER=0xfffffff017004000;KC_HEADER=0xfffffe0007004000
PHYSICAL=[0x700000000,0x700100000,0x700200000]
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions header args images_published'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

class Image:
 def __init__(self,path):
  self.path=Path(path);self.raw=self.path.read_bytes();assert self.raw[:4]==b'\xcf\xfa\xed\xfe';self.segments=[];p=32
  self.header_size=32+struct.unpack_from('<I',self.raw,20)[0]
  for _ in range(struct.unpack_from('<I',self.raw,16)[0]):
   cmd,n=struct.unpack_from('<II',self.raw,p)
   if cmd==0x19:
    name,va,vs,off,fs=struct.unpack_from('<16sQQQQ',self.raw,p+8);self.segments.append((va,vs,off,fs,name.rstrip(b'\0').decode()))
   p+=n
 def read(self,a,n):
  for va,vs,off,fs,name in self.segments:
   if va<=a and a+n<=va+fs:
    pos=off+a-va;return self.raw[pos:pos+n],dict(file=str(self.path),file_offset=pos,segment=name,immutable_source=True)
  raise KeyError(('not original file backed',hex(a),n))

def files(k_or_files=None):
 if isinstance(k_or_files,dict):return{n:Image(k_or_files[n])for n in('sptm','txm')}
 if hasattr(k_or_files,'path'):root=Path(k_or_files.path).parents[2]
 else:
  root=Path('../recovered-artifacts/firmware')if k_or_files is None else Path(k_or_files)
  if (root/'firmware').is_dir():root=root/'firmware'
 return{n:Image(root/name)for n,name in [('sptm','sptm.t8132.release.im4p.payload'),('txm','txm.iphoneos.release.im4p.payload')]}

def bind(k_or_files=None):
 im=files(k_or_files)['sptm'];w={};d={};cs=vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM)
 ranges=[(REGIONS,BOUNDARY),(B+0x89bf4,B+0x89c34),(B+0x89d48,B+0x89d5c),(PUBLISH,PUBLISH_END),(PROPERTY,B+0x727c4),(REQUIRED,B+0x72924),(B+0x6dc94,B+0x6dc9c),(STRCMP,B+0x6bef8)]
 receipts=[]
 for lo,hi in ranges:
  data,proof=im.read(lo,hi-lo);receipts.append(dict(entry=lo,end=hi,source=proof))
  for pc in range(lo,hi,4):
   word=data[pc-lo:pc-lo+4];i=next(cs.disasm(word,pc));w[pc]=word;d[pc]=(i.mnemonic,i.op_str)
   if pc-B in DT_WORDS:assert int.from_bytes(word,'little')==DT_WORDS[pc-B][0],hex(pc)
 return w,d,dict(build='21G101 SPTM firmware; AP21G93 is separate source domain',ranges=receipts,words=[[pc,word.hex(),*d[pc]]for pc,word in sorted(w.items())],old_target_executions=0)

def raw_node(optional=False,missing_required=False):
 props={'name':b'memory-map\0'}
 for name,pa in zip(['SPTM-ro','BootKC-ro','TXM-ro'],PHYSICAL):
  if missing_required and name=='SPTM-ro':continue
  props[name]=struct.pack('<QQ',pa,0x10000)
 if optional:props['SPTMDebug']=struct.pack('<QQ',PHYSICAL[0]+0x8000,0x4000)
 return adt.encode_node(props)

def declare_inputs(k_or_files,c,*,node=None,node_address=NODE,stack=STACK,args=ARGS,rows=None):
 ims=files(k_or_files);im=ims['sptm'];c.setdefault('blocks',[]);c.setdefault('source_blocks',[]);c.setdefault('private_ranges',[])
 def add(a,data,role,source=None):
  if source:
   for b in c['blocks']:
    lo=max(a,b['address']);hi=min(a+len(data),b['address']+len(b['data'])//2)
    if lo<hi:assert bytes.fromhex(b['data'][(lo-b['address'])*2:(hi-b['address'])*2])==data[lo-a:hi-a],('immutable overlap',hex(lo),role)
  missing=[(a,a+len(data))]
  for b in c['blocks']:
   lo=b['address'];hi=lo+len(b['data'])//2;missing=[q for x,y in missing for q in ([(x,min(y,lo))]if x<lo else[])+([(max(x,hi),y)]if y>hi else[])if q[0]<q[1]]
  for lo,hi in missing:c['blocks'].append(dict(address=lo,data=data[lo-a:hi-a].hex()))
  c['source_blocks'].append(dict(address=a,bytes=len(data),role=role,source=source))
 def source(a,n,role,image=im):
  data,proof=image.read(a,n);add(a,data,role,proof)
 node=raw_node()if node is None else bytes(node)
 if rows is None:rows=[(pa,va,4)for pa,va in zip(PHYSICAL,[SPTM_HEADER,KC_HEADER,TXM_HEADER])]
 add(node_address,node,'raw caller-supplied ADT memory-map node; serialization offset is explicit component ABI')
 add(WRAPPER,struct.pack('<QQ',node_address,len(node)),'raw caller DT region wrapper input')
 add(B+0x586f8,struct.pack('<Q',node_address),'explicit SPTM node-pointer function environment; root discovery/publication dependency remains')
 add(B+0x589a0,struct.pack('<Q',WRAPPER),'explicit SPTM wrapper-pointer function environment input')
 add(FLAGS,struct.pack('<Q',0x100),'serialized software translation-mode input')
 add(COUNT,struct.pack('<I',len(rows)),'public software translation row count input')
 add(ROWS,b''.join(struct.pack('<QQI4x',*row)for row in rows),'raw public PA/VA/page-count row inputs; target computes translation')
 source(DEBUG,0x30,'actual original DEBG/version2 header initializer; image fields initially zero')
 source(B+0x66e0,0x50,'original property-name literal pool including actual vector read windows')
 source(B+0x6be00,16,'original strcmp lane-index vector')
 source(B+0x9c000,4,'original strcmp scalar configuration word')
 for name,addr in [('sptm',SPTM_HEADER),('txm',TXM_HEADER)]:source(addr,ims[name].header_size,name+' original Mach-O header/load commands',ims[name])
 add(args,bytes([0xcc])*0x188,'raw caller-owned software Args; only+60 produced by this component')
 add(stack,bytes([0xcc])*0x4000,'private component stack/scratch')
 g=dict(args=args,node=node_address,wrapper=WRAPPER,sp=stack+0x3e00,debug=DEBUG,rows=ROWS,private_ranges=[[stack,stack+0x4000]])
 c['sptm_debug_geometry']=g;c['private_ranges'].extend(g['private_ranges']);return g

def abi(c,entry=REGIONS,arguments=()):
 g=c['sptm_debug_geometry'];x=[0]*31;x[30]=RETURN
 if entry==REGIONS:x[0]=B+0x66ec;x[21]=FLAGS;x[27]=B+0xa5000;x[23]=B+0x5b000;x[24]=B+0x59000;x[30]=BOUNDARY
 elif entry==PUBLISH:x[9]=g['args'];x[30]=PUBLISH_END
 else:x[:len(arguments)]=list(arguments)
 return dict(entry=entry,registers=x,sp=g['sp'],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,stop_pc=x[30])

def fixture(k_or_files=None,*,optional=False,missing_required=False,rows=None):
 c=dict(blocks=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,private_ranges=[],successful_callee_services=0,native_boot_admission=False,native_loader_handoff=False,
  source_domain='SPTM21G101 component functions; shared software byte Bus, independent Frame from AP21G93; no bank/MMU/PAC state import',
  software_CPU='Unicorn MAX CPU3 PAuth inactive, opaque returns; serialized same-backing memory')
 declare_inputs(k_or_files,c,node=raw_node(optional,missing_required),rows=rows);return c

def inputs(k_or_files=None):
 out=[]
 for name,kw in [('three-images-optional-absent',{}),('three-images-with-optional-debug',dict(optional=True)),('missing-required-SPTM-ro',dict(missing_required=True)),('missing-TXM-translation-row',dict(rows=[(PHYSICAL[0],SPTM_HEADER,4),(PHYSICAL[1],KC_HEADER,4)]))]:
  c=fixture(k_or_files,**kw);c.update(name=name,stages=['regions','publish']);out.append(c)
 return out

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];results=[]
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
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 for label in c['stages']:
  a=abi(c,REGIONS if label=='regions'else PUBLISH);r=Result();lib.vm_sptm_debug_header_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r));results.append(vr.pl.serial(r))
  if r.status:
   if not strict:strict.append([r.status,r.stop,r.missing,r.width])
   break
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),results=results,strict=strict,calls=calls,accesses=accesses,architecture_events=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-debug-header-producer'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real SPTM72858/726A0/string queries and three-row translations can publish original static debug header and actual75E74 Args+60 on fresh software input',expected='three images from raw DT PA and target translation; optional debug0/translated; required property and missing row preserve94A44/8D558 dependencies',reject='any public ordered read/write, applicableRAM, strict, pending, architecture or boundaryX0 disagreement',source='SPTM21G101 original file; no native handoff/oldLAB/CPU or successful query service',old_passed_scopes_reexecuted=0))
 w,d,src=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs(a.firmware))
 cases=load(ip);targets=[];published=None
 for c in cases:
  stages=[];previous=None
  for label in c['stages']:
   q=copy.deepcopy(c);q.update(abi(c,REGIONS if label=='regions'else PUBLISH))
   if previous:q['blocks']=copy.deepcopy(previous['blocks'])
   pp=out/(c['name']+'-'+label+'-input.json.gz');tp=out/(c['name']+'-'+label+'-target.json.gz')
   if not pp.exists():compressed(pp,q)
   q=load(pp)
   if not tp.exists():
    if label=='publish'and published is not None:
     old,t0=published;assert all(q[n]==old[n]for n in('entry','registers','sp','initial_q','initial_nzcv'));t=copy.deepcopy(t0);r=copy.deepcopy(q);rows=replay_read_proof(r,t['accesses']);t['blocks']=r['blocks'];t['cached_original_prefix']=True;save(out/(c['name']+'-publish-read-proof.json'),dict(ABI_equal=True,all_ordered_reads_equal=True,accesses=len(rows),original_words_reexecuted=0))
    else:t=original(q,w,d)
    compressed(tp,t)
   t=load(tp)
   if label=='publish'and published is None:published=(q,t)
   stages.append(t);previous=t
   if t['status']:break
  targets.append(stages)
 if a.targets_only:print([dict(name=c['name'],stages=[dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for t in ts])for c,ts in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_debug_header.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_debug_header_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];checks=[]
 for c,ts in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);t=ts[-1];escaped=[]
  if t['pending']and t['pending'][-1]['target']in(B+0x94a44,B+0x94a84):escaped=[[t['frame']['sp'],t['frame']['sp']+24]]
  private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
  def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
  ga=beats(g['accesses']);ta=beats([r for t in ts for r in t['accesses']]);diff={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));diff=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
  save(co/(c['name']+'-difference.json'),dict(accesses=diff,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
  assert not diff and not ram,(c['name'],diff,ram[:24])
  assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
  assert len(g['calls'])==len(t['pending'])
  for call,raw in zip(g['calls'],t['pending']):assert all(call[n]==raw[n]for n in('pc','target','return_pc'))and call['arguments'][0]==raw['arguments'][0]
  assert g['architecture_events']==[e for t in ts for e in t['architecture_events']]
  for result,target in zip(g['results'],ts):
   if not target['status']:assert not result['returned']and result['value']==target['frame']['x'][0]
  checks.append(dict(name=c['name'],status='PASS_BOUNDARY'if not t['status']else'PASS_EXACT_DEPENDENCY',new_original_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),ordered_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm),stop=hex(t['stop']),strict=t['strict'],results=g['results']))
 result=dict(status='PASS_REAL_SPTM_DEBUG_HEADER_AND_ARGS60',cases=checks,successful_callee_services=0,native_boot_admission=False,old_passed_scopes_reexecuted=0);save(out/'checks.json',result);save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
