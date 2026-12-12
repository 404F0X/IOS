"""Target PE_init_platform fresh prefix on caller-owned BootArgs and DT bytes."""
from __future__ import annotations
import argparse,ast,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
import vnode_pageout_bus_check as oracle
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ENTRY,END=B+0x8702e2c,B+0x8702f60
PE=B+0x7ad54c8;BOOT=0x9c00000;TREE=0x9d00000;STACK=0x9e00000;SP=STACK+0x3f00
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions'.split()]+[(n,C.c_uint)for n in'status returned reached_dt'.split()]

def _admit(c,address,data):
 cells=memory(c['blocks']);pending=[];start=None
 for j,b in enumerate(data):
  a=address+j
  if a in cells:
   if cells[a]!=b:raise ValueError(('overlapping PE input differs',hex(a),cells[a],b))
   if start is not None:c['blocks'].append(dict(address=start,data=bytes(pending).hex()));pending=[];start=None
  else:
   if start is None:start=a
   pending.append(b)
 if start is not None:c['blocks'].append(dict(address=start,data=bytes(pending).hex()))

def declare_inputs(k,c):
 """Add cold PE declarations, raw output backing and immutable source bytes.

 The caller separately owns BootArgs, tree and stack. No DT runtime result or
 BootArgs pointer is supplied by this helper; overlapping bytes must agree.
 """
 from early_map_zone_check import section
 c.setdefault('blocks',[]);c.setdefault('pe_input_sources',[])
 for a,n in[(B+0x7ad54b8,4),(PE,0xb0)]:
  _admit(c,a,bytes(n));c['pe_input_sources'].append(dict(address=hex(a),bytes=n,
   source='fresh software PE storage; PE_state uninitialized C global has cold zero initialization, pexpert/arm/pe_init.c:36',role='cold declaration and output storage, not PE/DT published values'))
 for a,n in[(B+0x70afb00,0x20),(B+0x7fc6800,0x20)]:
  data,proof=section(k,a,n);_admit(c,a,data);c['pe_input_sources'].append(dict(address=hex(a),data=data.hex(),source=proof,role='actual immutable pixelFormat/strlen table bytes'))
 for a,n in[(B+0x7ad53d8,0x1c)]:
  _admit(c,a,bytes([0xcc])*n);c['pe_input_sources'].append(dict(address=hex(a),bytes=n,role='raw CC output storage for target SecureDT initializer; no result supplied'))
 return c

def abi(c,*,boot_args=BOOT,sp=None,return_pc=END):
 x=[0]*31;x[1]=boot_args;x[30]=return_pc
 return dict(entry=ENTRY,registers=x,sp=c.get('sp',SP)if sp is None else sp,
  initial_q=c.get('initial_q',bytes(512).hex()),initial_nzcv=c.get('initial_nzcv',0x20000000))

def bind(k):
 w={};d={};rows=[];cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 spans=[(ENTRY,END),(B+0x8125fcc,B+0x8126044),(B+0x7fc68c0,B+0x7fc6924),(B+0x7fc0a50,B+0x7fc0b2c)]
 for lo,hi in spans:
  for pc in range(lo,hi,4):
   word=k.word(pc)[0];i=next(cs.disasm(word,pc));w[pc]=word;d[pc]=(i.mnemonic,i.op_str);rows.append([pc,word.hex(),i.mnemonic,i.op_str])
 return w,d,dict(build='21G93',entry=hex(ENTRY),boundary=hex(END),spans=spans,words=rows,
  stack_canary='no stack-canary read occurs before8702F60; no canary input admitted')

def tree_input(path):
 file=HERE.parent/'sptm_startup_memory/device_tree.py'
 definition=next(n for n in ast.parse(file.read_text()).body if isinstance(n,ast.FunctionDef)and n.name=='project_template')
 ns=dict(struct=struct);exec(compile(ast.fix_missing_locations(ast.Module(body=[definition],type_ignores=[])),str(file)+':unchanged-input-projection','exec'),ns)
 return ns['project_template'](path.read_bytes())

def remove(c,a,n):
 cells=memory(c['blocks']);cells={x:b for x,b in cells.items()if not a<=x<a+n};blocks=[];start=None;data=[];last=None
 for address in sorted(cells):
  if last is not None and address!=last+1:blocks.append(dict(address=start,data=bytes(data).hex()));start=None;data=[]
  if start is None:start=address
  data.append(cells[address]);last=address
 if start is not None:blocks.append(dict(address=start,data=bytes(data).hex()))
 c['blocks']=blocks

def cases(k,dt_path):
 blob,changes,_=tree_input(dt_path)
 c=dict(name='explicit-software-BootArgs-first-PE-DT-publication',blocks=[],sp=SP,architecture={},profile=1,software_profile=7,
  private_ranges=[[STACK,STACK+0x4000]],native_boot_admission=False,successful_callee_services=0,
  provenance=['fresh explicit software BootArgs/video/DT-address ABI; no native address or PE state imported',
   'archive DT content projected only by clearing property-length bit31; projection does not execute a loader'],
  device_tree_source=dict(path=str(dt_path),software_address=TREE,bytes=len(blob),projection=changes),unicorn_cpu_model=3)
 for a,data in[(BOOT,bytes(0x480)),(TREE,blob),(STACK,bytes(0x4000))]:_admit(c,a,data)
 # All values are caller-owned software BootArgs inputs, consumed by target PE.
 for off,v,n in[(0x60,TREE,8),(0x68,len(blob),4),(0x28,0x12340000,8),(0x30,1,8),
  (0x38,0x2000,8),(0x40,0x800,8),(0x48,0x600,8),(0x50,0x02010320,8)]:put(c,BOOT+off,v,n)
 declare_inputs(k,c);c.update(abi(c));rows=[]
 for name,a,n in[('missing-native-PE-initialized',PE,4),('missing-BootArgs-DT-pointer',BOOT+0x60,8),('missing-BootArgs-video',BOOT+0x28,8)]:
  z=copy.deepcopy(c);z['name']=name;remove(z,a,n);rows.append(z)
 rows.append(c);return rows

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];events=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  b=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(b,'little');accesses.append(['r',pc,a,n,b.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  b=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(b,a));accesses.append(['w',pc,a,n,b.hex()]);return 1
 @Action
 def action(_,kind,pc,w,out):strict.append([3,pc,w,0]);return 0
 @Invoke
 def invoke(_,p,out):
  q=p.contents;calls.append(vr.pl.serial(q));out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target
  strict.append([4,q.target,q.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_pe_bootstrap_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),accesses=accesses,strict=strict,architecture_events=events,Device=[],calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,out):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);tm,gm=memory(t['blocks']),memory(g['blocks']);delta={}
 if ta!=ga:
  j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));delta=dict(index=j,original=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 save(out/(c['name']+'-difference.json'),dict(accesses=delta,RAM=ram[:24],original_strict=t['strict'],C_strict=g['strict']))
 assert not delta and not ram,(c['name'],delta,ram[:10])
 assert(t['status'],t['stop'],t['strict'])==(g['status'],g['stop'],g['strict']),[t['strict'],g['strict']]
 assert not t['architecture_events']and not g['architecture_events']and not t['Device']and not g['Device']
 assert not g['result']['returned']
 val=lambda a,n=8:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
 if not t['status']:
  assert g['result']['reached_dt']and t['stop']==END
  assert val(PE+0x98)==TREE and val(PE+0xa8)==c['device_tree_source']['bytes']and val(PE+0xa0)==BOOT
  assert val(B+0x7ad53d8)==TREE and val(B+0x7ad53e8)==TREE+c['device_tree_source']['bytes']and val(B+0x7ad53f0,4)==1
 return dict(name=c['name'],status='PASS_PREFIX_BOUNDARY'if not t['status']else'PASS_STRICT',new_original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],
  ordered_public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),reached_dt=bool(g['result']['reached_dt']))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--device-tree',type=Path,default=Path('../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload'));p.add_argument('--output',type=Path,default=Path('../../pe-dt-bootstrap'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real PE fresh prefix consumes explicit caller BootArgs DT/video and publishes PE plus SecureDT fields on the same Bus',
  expected='missing initialized/DT/video retain8702E60/EB4/EC4; complete caller ABI reaches8702F60 with no full function return',
  reject='any public ordered access/RAM/strict/architecture difference or host publication of DT results',old_guest_scopes_reexecuted=0,native_boot_admission=False,successful_callee_services=0))
 k=KC(a.kernel);w,d,src=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(k,a.device_tree))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,oracle.raw(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'pe_bootstrap.c'),str(HERE/'secure_dt.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_pe_bootstrap_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='PASS_TARGET_PE_DТ_PREFIX',rows=rows,new_original_words=sum(t['instructions']for t in targets),full_PE_returned=False,old_guest_scopes_reexecuted=0)
 save(out/'checks.json',result);save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
