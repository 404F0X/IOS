"""Actual SPTM7604C shared-metadata Args writer, fresh software component ABI."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
import sptm_debug_header_check as debug
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
from arm_vm_layout_check import original
B=debug.B;ENTRY=B+0x7604c;BOUNDARY=B+0x760f0
ARGS=0x9a01000;STACK=0xa100000;SP=STACK+0x1000;RETURN=0x110000
FIELDS=[('physical_start',0x5bb40,8,0x700000000),('physical_end',0x5bb48,8,0x700300000),
 ('virtual_start',0x59228,8,B+0x4000),('virtual_end',0xa5e20,8,B+0xc4000),
 ('root_pa',0x5bb30,8,0x700004000),('dense_table',0x594e0,8,B+0x64000),
 ('sparse_count',0x594c8,4,1),('sparse_table',0x594d0,8,B+0x63000),
 ('io_ranges',0x59130,8,B+0x62000),('io_count',0x59138,4,2)]
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions args shared io_ranges io_count sparse_table sparse_count'.split()]+[('registers',U*31),('sp',U),('status',C.c_uint),('returned',C.c_uint)]

def bind(k_or_files=None):
 im=debug.files(k_or_files)['sptm'];data,proof=im.read(ENTRY,BOUNDARY-ENTRY);cs=vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM);w={};d={}
 for i in cs.disasm(data,ENTRY):w[i.address]=data[i.address-ENTRY:i.address-ENTRY+4];d[i.address]=(i.mnemonic,i.op_str)
 assert len(w)*4==len(data)
 return w,d,dict(build='21G101 SPTM; independent from AP21G93',entry=ENTRY,end=BOUNDARY,source=proof,
  words=[[pc,word.hex(),*d[pc]]for pc,word in w.items()],scope='actual shared-publication fragment, not full75E14 constructor')

def declare_inputs(k_or_files,c,*,args=ARGS,stack=STACK,values=None):
 # No file data is needed by these words: ADR publishes pointers, it does not read
 # pointed-to objects. The real file-backed instruction bytes are bound separately.
 del k_or_files
 c.setdefault('blocks',[]);c.setdefault('source_blocks',[]);c.setdefault('private_ranges',[]);values={}if values is None else dict(values)
 def add(a,data,role,proof=None):
  if proof and proof.get('immutable_source'):
   for b in c['blocks']:
    lo=max(a,b['address']);hi=min(a+len(data),b['address']+len(b['data'])//2)
    if lo<hi:assert bytes.fromhex(b['data'][(lo-b['address'])*2:(hi-b['address'])*2])==data[lo-a:hi-a],('immutable overlap',hex(lo))
  missing=[(a,a+len(data))]
  for b in c['blocks']:
   lo=b['address'];hi=lo+len(b['data'])//2;missing=[q for x,y in missing for q in ([(x,min(y,lo))]if x<lo else[])+([(max(x,hi),y)]if y>hi else[])if q[0]<q[1]]
  for lo,hi in missing:c['blocks'].append(dict(address=lo,data=data[lo-a:hi-a].hex()))
  c['source_blocks'].append(dict(address=a,bytes=len(data),role=role,source=proof,ownership='existing recipient bytes retained; only uncovered input/storage added'))
 for name,off,n,default in FIELDS:
  add(B+off,int(values.get(name,default)).to_bytes(n,'little'),'explicit software SPTM global input: '+name,dict(kind='software_component_input',native_origin=False))
 add(args,bytes([0xcc])*0x188,'raw recipient-owned software Args; actual writer produces+D0..+158')
 add(stack,bytes([0xcc])*0x1000,'raw private software component stack (this fragment has no stack access)')
 g=dict(args=args,shared=args+0xd0,sp=stack+0x1000,entry=ENTRY,boundary=BOUNDARY,source_globals={name:B+off for name,off,_,_ in FIELDS},private_ranges=[[stack,stack+0x1000]])
 c['sptm_shared_geometry']=g;c['private_ranges'].extend(g['private_ranges']);return g

def abi(c,entry=ENTRY):
 g=c['sptm_shared_geometry'];x=[0x12340000+j for j in range(31)]
 x[8]=g['args']+0x58;x[19]=B+0x59000;x[20]=B+0x5b000;x[30]=RETURN
 return dict(entry=entry,registers=x,sp=g['sp'],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,stop_pc=BOUNDARY)

def fixture(k_or_files=None,*,values=None):
 c=dict(blocks=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,private_ranges=[],successful_callee_services=0,
  native_boot_admission=False,native_loader_handoff=False,source_domain='SPTM21G101 explicit software globals; shared byte Bus with independent AP21G93 Frame',
  software_CPU='Unicorn MAX CPU3; PAuth inactive, opaque return; serialized single PE')
 declare_inputs(k_or_files,c,values=values);c.update(abi(c));return c

def inputs(k_or_files=None):
 c=fixture(k_or_files);c['name']='software-shared-globals'
 absent=copy.deepcopy(c);absent['name']='missing-IO-pointer-global';a=B+0x59130
 absent['blocks']=[b for b in absent['blocks']if not(b['address']==a and len(b['data'])==16)]
 return[c,absent]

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
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_sptm_shared_args_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),strict=strict,calls=calls,accesses=accesses,architecture_events=[],
  frame=dict(x=list(r.registers),sp=r.sp,pc=r.stop,nzcv=c['initial_nzcv']>>28,q=c['initial_q']),
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-shared-args'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actualSPTM7604C publication copies explicit software source globals into rawArgs+D0..158, including sparse130 andIO138/140',expected='normal ends760F0 before counter read; missing59130 stops760BC preserving prior writes',reject='ordered public access, any applicableRAM, fullGPR/SP/NZCV/Q, strict or boundary disagreement',old_passed_scopes_reexecuted=0,native_boot_admission=False,successful_callee_services=0))
 w,d,src=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs(a.firmware))
 cases=load(ip);targets=[]
 for c in cases:
  pp=out/(c['name']+'-input.json.gz');tp=out/(c['name']+'-target.json.gz')
  if not pp.exists():compressed(pp,c)
  if not tp.exists():compressed(tp,original(load(pp),w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_shared_args.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_shared_args_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];checks=[]
 for c,t in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp)
  def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows for j in range(0,n,8)]
  ga,ta=beats(g['accesses']),beats(t['accesses']);diff={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));diff=dict(index=j,C=ga[max(0,j-2):j+4],original=ta[max(0,j-2):j+4],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if gm[a]!=tm[a]]
  # A failed Unicorn LDR clears its destination before raising the Python memory
  # hook exception. The saved pre-instruction Frame is the strict checkpoint.
  tf=t['strict_before_frame']if t['status']else t['frame']
  save(co/(c['name']+'-difference.json'),dict(accesses=diff,RAM=ram[:24],C_result=g['result'],original_strict=t['strict'],C_frame=g['frame'],original_frame=tf,frame_source='fault-before'if t['status']else'boundary'))
  assert not diff and not ram,(c['name'],diff,ram[:24])
  assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict'])
  assert not g['calls']and not t['pending']and g['architecture_events']==t['architecture_events']==[]
  assert g['frame']==tf,(c['name'],'architecture frame')
  assert g['result']['returned']==0 and g['result']['value']==t['frame']['x'][0]
  checks.append(dict(name=c['name'],status='PASS_BOUNDARY'if not t['status']else'PASS_EXACT_DEPENDENCY',new_original_words=t['instructions'],ordered_accesses=len(ga),RAM_bytes=len(gm),stop=hex(t['stop']),strict=t['strict']))
 result=dict(status='PASS_REAL_SPTM_SHARED_ARGS',cases=checks,successful_callee_services=0,native_boot_admission=False,old_passed_scopes_reexecuted=0);save(out/'checks.json',result);save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
