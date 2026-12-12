"""Real21G93 AP libsptm_init, raw Args ABI and strict source-field boundaries."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
import vnode_pageout_bus_check as oracle
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ENTRY=B+0x87268b0;END=B+0x8726990;RETURN=0x110000
ARGS=0xb100000;LIBRARY=ARGS+0xd0;SP=0xb207f00
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions'.split()]+[(n,C.c_uint)for n in'status returned'.split()]

def declare_inputs(k,c):
 """Only raw recipient outputs. Never manufacture Args or exported values."""
 c.setdefault('blocks',[]);cells=memory(c['blocks']);c.setdefault('libsptm_initialize_input_sources',[])
 for address,n in[(B+0x7ad6468,1),(B+0x7ad6470,0x84)]:
  start=None;pending=[]
  for a in range(address,address+n):
   if a in cells:
    if start is not None:c['blocks'].append(dict(address=start,data=bytes(pending).hex()));start=None;pending=[]
   else:
    if start is None:start=a
    pending.append(0xcc)
  if start is not None:c['blocks'].append(dict(address=start,data=bytes(pending).hex()))
  c['libsptm_initialize_input_sources'].append(dict(address=hex(address),bytes=n,role='raw output storage; existing same-Bus bytes preserved; target is sole publisher'))
 return c

def abi(c,*,args=LIBRARY,sp=None,return_pc=RETURN):
 x=[0]*31;x[0]=args;x[30]=return_pc
 return dict(entry=ENTRY,registers=x,sp=c.get('sp',SP)if sp is None else sp,
  initial_q=c.get('initial_q',bytes(512).hex()),initial_nzcv=c.get('initial_nzcv',0x20000000))

def bind(k):
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);w={};d={}
 for pc in range(ENTRY,END,4):
  raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 return w,d,dict(build='21G93',entry=hex(ENTRY),end=hex(END),words=[[pc,raw.hex(),*d[pc]]for pc,raw in w.items()],
  caller='814F824 ADD X0,X20,D0;814F828 BL87268B0',
  algorithm_sources=['research/apfs_pageout/shared_metadata_readable.c:11..30','research/vm_upl_lifetime/owned_page_lifecycle.c:43..64'],
  public_source='xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c:620..643; private layout bound by target words')

def cases(k):
 c=dict(name='software-raw-SPTMArgs-version3',blocks=[],architecture={},profile=1,software_profile=7,
  unicorn_cpu_model=3,private_ranges=[],native_boot_admission=False,old_LAB_imported=False,successful_callee_services=0,
  provenance='fresh explicit software complete Args carrier; anonymous layout bytes and numeric IO/region inputs are caller ABI, not native SPTM exporter outputs')
 c['blocks'].append(dict(address=ARGS,data=(b'\xcc'*0x188).hex()));declare_inputs(k,c);c.update(abi(c))
 for off,value,n in[(0,3,4),(8,0xb300000,8),(0x10,0xb310000,8),
  (0x18,0x3000000000,8),(0x20,0x3002000000,8),(0x28,B+0x20000000,8),(0x30,B+0x22000000,8),
  (0x38,0x3000048000,8),(0x40,B+0x24000000,8),(0x48,B+0x25000000,8),(0x50,0,8),
  (0x58,7,4),(0x60,B+0x26000000,8),(0x68,B+0x27000000,8),(0x70,88,4),
  (0x78,B+0x28000000,8),(0x80,B+0x29000000,8),(0x88,10,4)]:put(c,LIBRARY+off,value,n)
 rows=[c]
 from secure_dt_check import remove
 for name,off,n in [('missing-IO-pointer',0x68,8),('missing-IO-count',0x70,4)]:
  q=copy.deepcopy(c);q['name']=name;remove(q,LIBRARY+off,n);rows.append(q)
 q=copy.deepcopy(c);q['name']='software-version2-no-extension-backing';put(q,LIBRARY,2,4);remove(q,LIBRARY+0x78,0x14);rows.append(q)
 q=copy.deepcopy(c);q['name']='null-library-argument';q.update(abi(q,args=0));remove(q,ARGS,0x188);rows.append(q)
 return rows

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):events.append([kind,pc,operand]);strict.append([3,pc,operand,0]);return 0
 @Invoke
 def invoke(_,p,out):
  q=p.contents;calls.append(vr.pl.serial(q));out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target;strict.append([4,q.target,q.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_libsptm_initialize_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,Device=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,out):
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,data in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);tm,gm=memory(t['blocks']),memory(g['blocks']);difference={}
 if ta!=ga:
  j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));difference=dict(index=j,original=ta[max(0,j-2):j+6],C=ga[max(0,j-2):j+6],counts=[len(ta),len(ga)])
 ram=[hex(a)for a in tm if tm[a]!=gm[a]];save(out/(c['name']+'-difference.json'),dict(accesses=difference,RAM=ram[:24],original_strict=t['strict'],C_strict=g['strict']))
 assert not difference and not ram,(c['name'],difference,ram[:10])
 assert(t['status'],t['stop'],t['strict'])==(g['status'],g['stop'],g['strict']),(t['strict'],g['strict'])
 assert not t['architecture_events']and not g['architecture_events']and not t['Device']and not g['Device']and not g['calls']
 if not t['status']:assert g['result']['returned']and g['result']['value']==t['frame']['x'][0]
 else:assert not g['result']['returned']
 return dict(name=c['name'],status='PASS_RETURN'if not t['status']else'PASS_STRICT',new_original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],
  ordered_accesses=len(ta),all_RAM_bytes=len(tm),returned=bool(g['result']['returned']),return_value=g['result']['value'])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../libsptm-initialize'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual AP libsptm_init publishes same-Bus library state from explicit source Args, retaining first missing field and ready-last ordering',
  expected='version3/2 return0, null returns2, absent IO pointer/count stops872692C/872693C before ready',reject='any ordered access, entire RAM, strict or return mismatch; host-published outputs or successful callee services',native_boot_admission=False,old_LAB_imported=False,old_guest_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,source=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',source)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(k))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,oracle.raw(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],strict=t['strict'],value=t['frame']['x'][0])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'libsptm_initialize.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_libsptm_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='PASS_LIBSPTM_INITIALIZE',rows=rows,new_original_words=sum(t['instructions']for t in targets),old_guest_scopes_reexecuted=0,old_LAB_imported=False,successful_callee_services=0)
 save(out/'checks.json',result);save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
