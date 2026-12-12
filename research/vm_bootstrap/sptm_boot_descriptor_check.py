"""Actual883D4 descriptor publisher on explicit software input, strict diagnostics."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'));sys.path.insert(0,str(HERE.parents[1]))
import vnode_reference_check as vr
import sptm_debug_header_check as image
from research.sptm_startup_memory.boot_layout_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from arm_vm_layout_check import original
B=image.B;ENTRY=B+0x883d4;END=B+0x884c8;RETURN=0x110000
FLAGS=B+0xa53f8;COUNT=B+0xa5410;ROWS=B+0xa5418
STACK=0xc000000;SP=STACK+0x3e00;NAME=0x1c00000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions descriptor count'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k_or_files=None):
 im=image.files(k_or_files)['sptm'];raw,proof=im.read(ENTRY,END-ENTRY);w={};d={}
 for i in vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM).disasm(raw,ENTRY):
  word=raw[i.address-ENTRY:i.address-ENTRY+4];assert int.from_bytes(word,'little')==WORDS[i.address-B][0],hex(i.address);w[i.address]=word;d[i.address]=(i.mnemonic,i.op_str)
 assert len(w)*4==len(raw)
 return w,d,dict(build='21G101 SPTM, independent of AP21G93',entry=ENTRY,end=END,source=proof,algorithm='startup_memory/boot_caller.c descriptor plus actual target guards and flags byte',words=[[pc,word.hex(),*d[pc]]for pc,word in w.items()])

def declare_inputs(k_or_files,c,*,stack=STACK,sp=None):
 """Add raw row/stack backing and immutable literals; count/phase stay upstream."""
 im=image.files(k_or_files)['sptm'];c.setdefault('blocks',[]);c.setdefault('source_blocks',[]);c.setdefault('private_ranges',[])
 def add(a,data,role,proof=None):
  if proof and proof.get('immutable_source'):
   for b in c['blocks']:
    lo=max(a,b['address']);hi=min(a+len(data),b['address']+len(b['data'])//2)
    if lo<hi:assert bytes.fromhex(b['data'][(lo-b['address'])*2:(hi-b['address'])*2])==data[lo-a:hi-a],('immutable overlap',hex(lo),role)
  missing=[(a,a+len(data))]
  for b in c['blocks']:
   lo=b['address'];hi=lo+len(b['data'])//2;missing=[q for x,y in missing for q in ([(x,min(y,lo))]if x<lo else[])+([(max(x,hi),y)]if y>hi else[])if q[0]<q[1]]
  for lo,hi in missing:c['blocks'].append(dict(address=lo,data=data[lo-a:hi-a].hex()))
  c['source_blocks'].append(dict(address=a,bytes=len(data),role=role,source=proof,ownership='raw existing recipient bytes preserved; immutable overlaps checked'))
 add(ROWS,bytes([0xcc])*(40*40),'raw40 descriptor slots; only actual field stores initialize bytes')
 add(stack,bytes([0xcc])*0x4000,'raw private caller stack; actual diagnostic argument bytes become public')
 for a,n in[(B+0xcbf0,0x50),(B+0xcf90,0xb0)]:
  raw,proof=im.read(a,n);add(a,raw,'actual diagnostic format/assertion literals',proof)
 g=dict(rows=ROWS,count=COUNT,flags=FLAGS,name=NAME,sp=stack+0x3e00 if sp is None else sp,private_ranges=[[stack,stack+0x4000]])
 c['sptm_descriptor_geometry']=g;c['private_ranges'].extend(g['private_ranges']);return g

def abi(c,*,name=NAME,kind=8,physical=0x3000100000,pages=3,flags=0x1a5,sp=None,return_pc=RETURN,frame=None):
 if frame is not None:return dict(entry=ENTRY,registers=frame['x'],sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
 x=[0x34560000+j for j in range(31)];x[:5]=[name,kind,physical,pages,flags];x[30]=return_pc
 return dict(entry=ENTRY,registers=x,sp=c['sptm_descriptor_geometry']['sp']if sp is None else sp,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def fixture(k_or_files=None,*,phase=0,count=0,**kwargs):
 c=dict(blocks=[],private_ranges=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  native_boot_admission=False,native_loader_handoff=False,successful_callee_services=0,
  software_CPU='Unicorn MAX/CPU3, inactive PAuth, opaque caller return; serialized single PE',
  source_domain='explicit software phase/count/name/PA/page-count ABI and raw descriptor/stack storage; no completed descriptors or native inventory')
 declare_inputs(k_or_files,c)
 for a,data,role in[(FLAGS,struct.pack('<Q',phase),'explicit software phase input'),(COUNT,struct.pack('<I',count),'explicit software descriptor count input'),(NAME,b'SOFTWARE-AVAILABLE\0','raw caller software descriptor name input')]:
  c['blocks'].append(dict(address=a,data=data.hex()));c['source_blocks'].append(dict(address=a,bytes=len(data),role=role,source=dict(native_origin=False)))
 c.update(abi(c,**kwargs));return c

def remove(c,a,n):
 out=[]
 for b in c['blocks']:
  lo=b['address'];data=bytes.fromhex(b['data']);hi=lo+len(data)
  if hi<=a or lo>=a+n:out.append(b);continue
  if lo<a:out.append(dict(address=lo,data=data[:a-lo].hex()))
  if hi>a+n:out.append(dict(address=a+n,data=data[a+n-lo:].hex()))
 c['blocks']=out

def inputs(k=None):
 rows=[]
 def new(label,**kw):c=fixture(k,**kw);c['name']=label;rows.append(c);return c
 new('normal-descriptor')
 c=new('zero-pages-allowed-before-name-kind-count',name=0,kind=0x37,pages=0,flags=2);remove(c,COUNT,4);remove(c,ROWS,40*40)
 new('zero-pages-forbidden',pages=0,flags=0)
 new('null-name',name=0)
 new('invalid-kind',kind=0x37)
 new('descriptor-count-full',count=40)
 new('phase-bit7-forbidden',phase=0x80)
 c=new('missing-phase-input');remove(c,FLAGS,8)
 c=new('missing-count-input');remove(c,COUNT,4)
 c=new('missing-PA-slot-after-partial-publication');remove(c,ROWS+16,8)
 return rows

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):calls.append(vr.pl.serial(p.contents));return 0
 bus=Bus(None,read,read,write,action);r=Result();lib.vm_sptm_boot_descriptor_reference(C.byref(bus),ENTRY,(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),strict=strict,pending=[vr.pl.serial(r.pending)]if r.pending.target else[],calls=calls,architecture_events=[],accesses=accesses,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 escaped=[]
 if t['pending']:
  pc=t['pending'][-1]['pc'];n={B+0x8846c:16,B+0x88484:8,B+0x884a0:16,B+0x884b8:8,B+0x884c4:0}[pc]
  if n:escaped=[[c['sp']-0x20,c['sp']-0x20+n]]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);diff={}
 if ta!=ga:
  j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));diff=dict(index=j,original=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 save(path,dict(accesses=diff,RAM=ram[:24],original_strict=t['strict'],C_result=g['result'],public_diagnostic_stack=escaped))
 assert not diff and not ram,(c['name'],diff,ram[:24]);assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict'])
 assert not g['calls']and len(g['pending'])==len(t['pending'])
 for p,raw in zip(g['pending'],t['pending']):assert all(p[n]==raw[n]for n in('pc','target','return_pc'))and p['arguments'][0]==raw['arguments'][0]
 assert g['result']['value']==t['frame']['x'][0] and g['architecture_events']==t['architecture_events']==[]
 if not t['status']:assert g['result']['returned']and t['frame']['sp']==c['sp']
 else:assert not g['result']['returned']
 return dict(name=c['name'],status='PASS',new_original_words=t['instructions'],public_accesses=len(ta),RAM_bytes=sum(not private(a)for a in tm),strict=t['strict'],pending=t['pending'],public_diagnostic_stack=escaped,descriptor=g['result']['descriptor'],count=g['result']['count'])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-descriptor'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real883D4 publishes40B descriptors with precise guard order and X4 flags, preserving partial writes and real diagnostics',expected='normal increment/fields; zero+flagsbit1 skips name/kind/count; exact phase/name/kind/count/zero diagnostic and missing phase/count/PA-slot strict boundaries',reject='public ordered access, all applicableRAM including escaped diagnostic stack, strict/pending/return/architecture mismatch',native_boot_admission=False,successful_callee_services=0,old_passed_scopes_reexecuted=0))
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
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_boot_descriptor.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_descriptor_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];checks=[]
 for c,t in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  checks.append(compare(c,t,load(cp),co/(c['name']+'-difference.json')))
 result=dict(status='PASS_REAL_SPTM_BOOT_DESCRIPTOR',cases=checks,new_original_words=sum(t['instructions']for t in targets),successful_callee_services=0,native_boot_admission=False,old_passed_scopes_reexecuted=0);save(out/'checks.json',result);save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
