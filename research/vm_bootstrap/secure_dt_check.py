"""Actual SecureDT init/query/child/string helpers on an explicit software Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from arm_vm_layout_check import original
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
INIT=B+0x8702f2c;INIT_PE=B+0x8702f1c;PUBLISHED=B+0x8702f60
LOCKED=B+0x87007fc;LOOKUP=B+0x8700a50;PROPERTY=B+0x8700d6c
SKIP=B+0x8700c70;SKIPTREE=B+0x8700f14;STRCMP=B+0x8125b88
ROOT=B+0x7ad53d8;SIZE=ROOT+8;END=ROOT+16;INITIALIZED=ROOT+24
GUARD=B+0xab4d000;NAME=B+0x70afc9f;PE=B+0x7ad5560
DT=0x1900000;SP=0x9b07f00;STACK=SP-0x4000;RETURN=0x110000
PATH=0x1910000;KEY=PATH+0x200;OUT=PATH+0x400
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k):
 w,d,r=vr.source(k,[LOCKED,LOOKUP,PROPERTY,SKIP,SKIPTREE,STRCMP]);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for lo,hi in [(INIT_PE,PUBLISHED),(B+0x8703210,B+0x8703230)]:
  for pc in range(lo,hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 r.update(inline_init=[INIT_PE,PUBLISHED],overflow=[B+0x8703210,B+0x8703230],words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  public_source='xnu-xnu-10063.141.1/pexpert/gen/device_tree.c:68..275,330..378,478..529')
 return w,d,r

def encode_node(properties,children=()):
 """Raw ADT input encoder only. Properties are (ASCII name, bytes) pairs."""
 if isinstance(properties,dict):properties=list(properties.items())
 b=bytearray(struct.pack('<II',len(properties),len(children)))
 for name,data in properties:
  name=name.encode()if isinstance(name,str)else bytes(name);assert len(name)<32
  data=bytes(data);b+=name.ljust(32,b'\0')+struct.pack('<I',len(data))+data
  b+=bytes((-len(b))&3)
 for child in children:b+=child
 return bytes(b)

def default_tree():
 leaf=encode_node({'name':b'grandchild\0','opaque':b'abc'})
 unused=encode_node({'name':b'unused\0'},[leaf])
 ranges=encode_node({'name':b'memory-map\0','BootKC-ro':struct.pack('<QQ',0x80000000,0x4000),'BootKC-rx':struct.pack('<QQ',0x80004000,0x8000)})
 chosen=encode_node({'name':b'chosen\0','boot-args':b'\0'},[ranges])
 return encode_node({'name':b'device-tree\0'},[unused,chosen])

def fixture(k,tree=None,tree_address=DT,sp=SP):
 """Uninitialized raw caller tree and output storage; run init_abi to publish."""
 tree=default_tree()if tree is None else bytes(tree)
 from early_map_zone_check import section
 name,proof=section(k,NAME,5);assert name==b'name\0'
 x=[0x1122000000000000+i for i in range(31)];x[30]=RETURN
 c=dict(name='raw-software-DT-input',entry=INIT,sp=sp,registers=x,blocks=[],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,
  architecture={},profile=1,secure_dt_profile=7,unicorn_cpu_model=3,private_ranges=[[sp-0x4000,sp]],tree_address=tree_address,tree_size=len(tree),
  provenance='raw software ADT function input and caller-owned output backing; SecureDT globals are published exclusively by original/C initialization; no native BootArgs or foreign runtime state',
  cold_source=[dict(address=hex(NAME),bytes=5,source=proof)],successful_callee_services=0)
 for a,data in [(sp-0x4000,bytes(0x4000)),(ROOT,b'\xcc'*28),(tree_address,tree),(GUARD,struct.pack('<Q',0x7431534741524454)),(NAME,name),(PATH,b'\xcc'*0x500)]:
  c['blocks'].append(dict(address=a,data=data.hex()))
 return c

def abi(c,entry,args=(),sp=None,return_pc=RETURN):
 c=copy.deepcopy(c);c.update(entry=entry,sp=c['sp']if sp is None else sp);c.pop('stop_pc',None)
 c['registers']=[0x1122000000000000+i for i in range(31)];c['registers'][:len(args)]=list(args);c['registers'][30]=return_pc
 return c

def init_abi(c,via_pe=False,base=None,size=None):
 c=abi(c,INIT_PE if via_pe else INIT,return_pc=PUBLISHED);base=c['tree_address']if base is None else base;size=c['tree_size']if size is None else size
 if via_pe:
  c['blocks'].append(dict(address=PE,data=struct.pack('<QQQ',base,0xcc,size).hex()))
 else:c['registers'][8:10]=[base,size]
 c['stop_pc']=PUBLISHED;return c

def remove(c,a,n):
 blocks=[]
 for row in c['blocks']:
  start=row['address'];data=bytes.fromhex(row['data']);end=start+len(data)
  if end<=a or start>=a+n:blocks.append(row);continue
  if start<a:blocks.append(dict(address=start,data=data[:a-start].hex()))
  if end>a+n:blocks.append(dict(address=a+n,data=data[a+n-start:].hex()))
 c['blocks']=blocks

def queries(base):
 rows=[]
 def q(name,entry,args):
  c=abi(base,entry,args);c['name']=name;rows.append(c);return c
 def lookup(name,path,search=0):
  c=q(name,LOOKUP,[search,PATH,OUT]);put(c,PATH,int.from_bytes(path+b'\0','little'),len(path)+1);return c
 lookup('lookup-root-slash',b'/');lookup('lookup-empty-path',b'');lookup('lookup-child-and-grandchild',b'/chosen/memory-map')
 lookup('lookup-first-child',b'/unused');lookup('lookup-absent-child',b'/absent');lookup('lookup-trailing-slash',b'/chosen/')
 lookup('lookup-double-slash',b'/chosen//memory-map');lookup('lookup-component-too-long',b'/'+b'a'*64)
 # Child offsets are raw serialization offsets, not parsed query outputs.
 root_props=8+36+12;unused_len=len(encode_node({'name':b'unused\0'},[encode_node({'name':b'grandchild\0','opaque':b'abc'})]))
 chosen=DT+root_props+unused_len
 lookup('lookup-relative-search-point',b'memory-map',chosen)
 for name,key in [('property-present','name'),('property-absent','absent'),('property-next-record','boot-args')]:
  c=q(name,PROPERTY,[chosen,KEY,OUT,OUT+8,DT,base['tree_size']]);put(c,KEY,int.from_bytes(key.encode()+b'\0','little'),len(key)+1)
 c=q('property-null-entry',PROPERTY,[0,KEY,OUT,OUT+8,DT,base['tree_size']])
 c=q('property-node-header-outside-region',PROPERTY,[DT,KEY,OUT,OUT+8,DT,4])
 c=q('property-value-crosses-region-end',PROPERTY,[DT,KEY,OUT,OUT+8,DT,45]);put(c,KEY,int.from_bytes(b'name\0','little'),5)
 c=q('property-name-input-missing',PROPERTY,[DT,KEY,OUT,OUT+8,DT,base['tree_size']]);remove(c,KEY,1)
 c=q('property-output-pointer-missing',PROPERTY,[DT,KEY,OUT,OUT+8,DT,base['tree_size']]);put(c,KEY,int.from_bytes(b'name\0','little'),5);remove(c,OUT,8)
 c=q('property-output-size-missing',PROPERTY,[DT,KEY,OUT,OUT+8,DT,base['tree_size']]);put(c,KEY,int.from_bytes(b'name\0','little'),5);remove(c,OUT+8,4)
 c=lookup('lookup-initialized-storage-missing',b'/');remove(c,INITIALIZED,4)
 c=lookup('lookup-stack-guard-missing',b'/');remove(c,GUARD,8)
 c=lookup('lookup-path-input-missing',b'/');remove(c,PATH,1)
 c=lookup('lookup-node-boundary-panic',b'/x',DT+base['tree_size']-4)
 q('skip-properties-root',SKIP,[DT]);q('skip-subtree-recursive-first-child',SKIPTREE,[DT+root_props]);q('skip-properties-null',SKIP,[0])
 c=q('skip-properties-node-has-zero-properties',SKIP,[DT]);put(c,DT,0,4)
 q('is-locked-down-SPTM-constant',LOCKED,[])
 c=q('strcmp-signed-byte-difference',STRCMP,[PATH,KEY]);put(c,PATH,0x80,1);put(c,KEY,0x7f,1)
 c=q('strcmp-NUL-equal',STRCMP,[PATH,KEY]);put(c,PATH,0,1);put(c,KEY,0,1)
 return rows

def independent_input(c,original_producer,C_producer):
 """Derive query RAM from C's own initializer, plus raw caller-input edits."""
 template=memory(original_producer['blocks']);own=memory(C_producer['blocks']);wanted=memory(c['blocks']);edits=[]
 for a in list(own):
  if a not in wanted:del own[a]
 for a,v in wanted.items():
  if a not in template or v!=template[a]:
   assert not ROOT<=a<ROOT+28,'query fixture must not publish DT globals'
   own[a]=v;edits.append(a)
  else:assert a in own and own[a]==v,('independent initializer output differs',hex(a))
 assert own==wanted
 c=copy.deepcopy(c);c['blocks']=[dict(address=b['address'],data=bytes(own[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']]
 return c,dict(all_query_input_bytes_equal=True,query_input_bytes=len(own),raw_input_edit_bytes=len(edits),
  DT_globals_from='independent C initializer checkpoint',host_published_DT_globals=0,guest_and_C_prefix_reexecuted=0)
def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_secure_dt_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],c['secure_dt_profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),accesses=accesses,strict=strict,calls=calls,architecture_events=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../secure-dt-helpers'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='Target SecureDT publication and structured tree/property traversal can operate on raw caller-owned tree bytes with no host-published DT globals or successful callee services',
  expected='init writes actual globals; current SPTM lockdown returns true; lookup/property/skip/string return or preserve the first precise strict boundary; ordered public accesses, escaped panic stack, applicable RAM and architecture agree',
  rejected_by='any returned value, ordered access, strict PC/address/width, escape, applicable RAM or architecture mismatch',old_passed_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,receipt=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 # Actual initialization is performed once. Every query forks its resulting
 # same-Bus component state; there is no host installation of its outputs.
 ip=out/'init-input.json.gz';tp=out/'init-target.json.gz'
 if not ip.exists():compressed(ip,dict(init_abi(fixture(k)),name='init-raw-tree-publication'))
 if not tp.exists():compressed(tp,original(load(ip),w,d))
 init=load(ip);target=load(tp);base=copy.deepcopy(init);base['blocks']=target['blocks']
 inputs_path=out/'inputs.json.gz'
 if not inputs_path.exists():
  inputs=[init]+queries(base)
  pe=init_abi(fixture(k),True);pe['name']='init-from-real-PE-field-ABI';inputs.append(pe)
  null=init_abi(fixture(k),base=0,size=0);null['name']='init-null-tree';inputs.append(null)
  overflow=init_abi(fixture(k),base=0xfffffffffffffff0,size=0x40);overflow['name']='init-pointer-overflow-panic';inputs.append(overflow)
  compressed(inputs_path,inputs)
 inputs=load(inputs_path);targets=[]
 for c in inputs:
  path=out/(c['name']+'-target.json.gz')
  if not path.exists():compressed(path,target if c['name']=='init-raw-tree-publication'else original(c,w,d))
  targets.append(load(path))
 np=out/'null-uninitialized-lookup-input.json.gz';nt=out/'null-uninitialized-lookup-target.json.gz'
 if not np.exists():
  c=copy.deepcopy(next(c for c in inputs if c['name']=='init-null-tree'));t=load(out/'init-null-tree-target.json.gz');c['blocks']=t['blocks'];c=abi(c,LOOKUP,[0,PATH,OUT]);c['name']='null-uninitialized-lookup';compressed(np,c)
 if not nt.exists():compressed(nt,original(load(np),w,d))
 inputs.append(load(np));targets.append(load(nt))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 if not(co/'secure_dt.c').exists():(co/'secure_dt.c').write_bytes((HERE/'secure_dt.c').read_bytes())
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'secure_dt.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_secure_dt_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[];failures=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz');cc=c
  if c['entry']not in(INIT,INIT_PE):
   label='init-null-tree'if c['name']=='null-uninitialized-lookup'else'init-raw-tree-publication'
   cc,proof=independent_input(c,load(out/(label+'-target.json.gz')),load(co/(label+'-C.json.gz')))
   save(co/(c['name']+'-producer-read-proof.json'),proof)
  if not cp.exists():compressed(cp,reference(lib,cc))
  g=load(cp);r=g['result'];escaped=[]
  if t['pending']and t['pending'][-1]['target']==B+0x872d078:escaped=[[t['frame']['sp'],t['frame']['sp']+0x20]]
  private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
  def beats(accesses):return[[m,pc,addr+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,addr,n,data in accesses if not private(addr)for j in range(0,n,8)]
  ga,ta=beats(g['accesses']),beats(t['accesses']);difference={};errors=[]
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)]);errors.append('accesses')
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
  if ram:errors.append('RAM')
  if(g['status'],r['stop'],g['strict'])!=(t['status'],t['stop'],t['strict']):errors.append('strict')
  if g['architecture_events']!=t['architecture_events']:errors.append('architecture')
  pending=r['pending']
  if t['pending']:
   p=t['pending'][-1]
   if(pending['pc'],pending['target'],pending['return_pc'])!=(p['pc'],p['target'],p['return_pc']):errors.append('callee boundary')
   if any(pending['arguments'][j]!=p['arguments'][j]for j in range(8)if pending['defined_argument_mask']&(1<<j)):errors.append('callee args')
  elif pending['target']:errors.append('unexpected callee')
  if not t['status']and(not r['returned']or r['value']!=t['frame']['x'][0]):errors.append('return')
  save(co/(c['name']+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:24],C_result=r,original_strict=t['strict'],original_value=t['frame']['x'][0],public_stack=escaped))
  if errors:failures.append([c['name'],errors])
  rows.append(dict(name=c['name'],status='FAIL'if errors else'PASS',original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],returned=bool(r['returned']),value=hex(r['value']),public_accesses=len(ta),public_stack=escaped))
 checks=dict(status='FAIL'if failures else'PASS_SECURE_DT',cases=len(rows),original_words=sum(t['instructions']for t in targets),rows=rows,failures=failures,successful_callee_services=0,host_published_DT_globals=0,old_passed_scopes_reexecuted=0)
 save(co/'checks.json',checks);print(checks);assert not failures,failures
 if not(out/'checks.json').exists():save(out/'checks.json',checks)

if __name__=='__main__':main()
