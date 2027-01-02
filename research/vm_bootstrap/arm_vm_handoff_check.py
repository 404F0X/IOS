"""New explicit software BootArgs/SPTMArgs handoff, never native admission."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
import vnode_pageout_bus_check as oracle
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from early_map_inventory_check import replay_read_proof
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
COPY=B+0x814f6d8;COPY_END=B+0x814f730;VM=B+0x814fedc;LAYOUT=B+0x8150028
BOOT=0x9a00000;SPTM=0x9a01000;STACK=0x9b00000;SP=STACK+0x7f00
COUNT=0x9a02000;ROWS=0x9a03000;BOOT_COPY=B+0x79d89e8;SPTM_COPY=B+0x79d8e68
PHYS=0x3000000000;ROOT=PHYS+0x48000
OUTPUTS=[(0x7a65650,8),(0x7ad54b0,8),(0x79d8ff0,8),(0x79d8948,8),(0x7a64ca0,8),(0x7a93b30,8),
  (0x79d90f0,8),(0xab9bfb0,8),(0x7a93b38,8),(0xab8edf8,8),(0xaba1328,8),(0x7a65690,8),(0x7a9aa38,8),
  (0x7a64c90,8),(0x79d90e8,8),(0x79d90f8,8),(0x79d9100,8),(0x79d9108,8),(0x7a64c70,8),(0x7a64c78,8),(0x79d9110,8)]
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions mem_size physmap_base physmap_end avail_start avail_end root_pa root_va'.split()]+[(n,C.c_uint)for n in'status returned reached_layout'.split()]

def bind(k):
 w,d,src=vr.source(k,[B+0x7fc0a50,B+0x8726c8c]);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for lo,hi in[(COPY,COPY_END),(VM,LAYOUT),(B+0x81515e4,B+0x8151634)]:
  for pc in range(lo,hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 return w,d,dict(functions=src['functions'],partial_ranges=[[COPY,COPY_END],[VM,LAYOUT]],words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())])

def inputs():
 c=dict(name='uncapped',blocks=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  initial_q=bytes(512).hex(),initial_nzcv=0x20000000,successful_callee_services=0,native_boot_admission=False,
  physical_backing_installed=False,private_ranges=[[STACK,STACK+0x8000]],
  provenance=['fresh software function ABI with explicit raw BootArgs/SPTMArgs/public libsptm row inputs',
   'numeric PA fields are software test values; no DRAM/domain/device mapping is installed',
   'no old4MiB PCIe LAB checkpoint, completed global RAM, PAC bank or translation return is imported'])
 def add(a,n):c['blocks'].append(dict(address=a,data=(bytes([0xcc])*n).hex()))
 for a,n in[(BOOT,0x480),(SPTM,0x188),(STACK,0x8000),(COUNT,4),(ROWS,48),(BOOT_COPY,0x608)]:add(a,n)
 # Raw handoff carriers are initialized as caller-owned structures, not outputs.
 for a,n in[(BOOT,0x480),(SPTM,0x188)]:
  for j in range(n):put(c,a+j,0,1)
 for a,v,n in[(BOOT+8,B+0x20000000,8),(BOOT+0x10,PHYS,8),(BOOT+0x18,0x20001234,8),(BOOT+0x478,0x28000000,8),
  (SPTM+8,B+0x40000000,8),(SPTM+16,B+0x42000000,8),(SPTM+0x18,PHYS+0x200000,8),(SPTM+0xc8,0x12345678,8),(SPTM+0x108,ROOT,8),
  (COUNT,2,4),(ROWS,PHYS+0x40000000,8),(ROWS+8,B+0x50000000,8),(ROWS+16,0x100,4),
  (ROWS+24,PHYS,8),(ROWS+32,B+0x40000000,8),(ROWS+40,0x8000,4)]:put(c,a,v,n)
 for a,n in OUTPUTS:add(B+a,n)
 for a,n in[(B+0x7ad6468,1),(B+0x7ad6470,8),(B+0x7ad6478,8)]:add(a,n)
 for a,v,n in[(B+0x7ad6468,1,1),(B+0x7ad6470,COUNT,8),(B+0x7ad6478,ROWS,8)]:put(c,a,v,n)
 c['cap']=0
 out=[c]
 cap=copy.deepcopy(c);cap.update(name='capped',cap=0x10000000);out.append(cap)
 missing=copy.deepcopy(c);missing['name']='missing-public-row-size'
 for b in missing['blocks']:
  if b['address']==ROWS:
   data=bytes.fromhex(b['data']);b['data']=data[:40].hex();missing['blocks'].append(dict(address=ROWS+44,data=data[44:].hex()));break
 out.append(missing)
 no=copy.deepcopy(c);no['name']='root-outside-public-rows';put(no,ROWS+24,PHYS+0x10000000,8);out.append(no)
 return out

def abi(c,entry):
 x=[0]*31
 if entry==COPY:x[20]=c.get('boot_source',BOOT);x[21]=c.get('sptm_source',SPTM);x[30]=COPY_END
 else:x[0]=c['cap'];x[1]=BOOT_COPY;x[30]=LAYOUT
 return dict(entry=entry,registers=x,sp=SP,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def reference(lib,c,entries=(COPY,VM)):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];results=[]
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
  call=p.contents;calls.append(vr.pl.serial(call));out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target;strict.append([4,call.target,call.target,0]);return 0
 bus=Bus(None,read,read,write,action)
 for entry in entries:
  a=abi(c,entry);r=Result();lib.vm_arm_vm_handoff_reference(C.byref(bus),entry,(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r));results.append(vr.pl.serial(r))
  if r.status:break
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),results=results,accesses=accesses,strict=strict,architecture_events=events,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../arm-vm-handoff'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real handoff copies/publications and complete physical-prefix/libsptm row search can run on new explicit software argument carriers',
  expected='uncapped rounds20001234 to20000000; capped uses10000000; both derive physical/root globals and stop8150028; missing row preserves exact read fault',
  reject='any applicable ordered-access/RAM/architecture/strict disagreement',native_boot_admission=False,old_PCIe_LAB_used=False,successful_callee_services=0,
  CPU='Unicorn ARM64 MAX/CPU3 PAuth inactive; opaque returns and profile7',old_passed_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,src=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs())
 cases=load(ip);targets=[];copy_template=None;copy_initial=None
 for c in cases:
  stages=[];previous=None
  for label,entry in[('copy',COPY),('physical-prefix',VM)]:
   inp=copy.deepcopy(c);inp.update(abi(c,entry))
   if previous:inp['blocks']=copy.deepcopy(previous['blocks'])
   pp=out/(c['name']+'-'+label+'-input.json.gz');tp=out/(c['name']+'-'+label+'-target.json.gz')
   if not pp.exists():compressed(pp,inp)
   if not tp.exists():
    if label=='copy'and copy_template is not None:
     assert all(inp[n]==copy_initial[n]for n in('entry','registers','sp','initial_q','initial_nzcv'))
     q=copy.deepcopy(inp);proof=replay_read_proof(q,copy_template['accesses']);t=copy.deepcopy(copy_template);t['blocks']=q['blocks'];t['cached_original_prefix']=True
     save(out/(c['name']+'-copy-read-proof.json'),dict(all_ordered_reads_equal=True,accesses=len(proof),original_words_reexecuted=0))
    else:t=oracle.raw(inp,w,d)
    compressed(tp,t)
   t=load(tp)
   if label=='copy'and copy_template is None:copy_template=t;copy_initial=inp
   stages.append(t);previous=t
   if t['status']:break
  targets.append(stages)
  if not stages[-1]['status']:compressed_path=out/(c['name']+'-checkpoint.json.gz');
  if not stages[-1]['status']and not compressed_path.exists():compressed(compressed_path,dict(entry=stages[-1]['stop'],frame=stages[-1]['frame'],blocks=stages[-1]['blocks'],architecture=c['architecture'],native_boot_admission=False,source_input=str(out/(c['name']+'-copy-input.json.gz')),stages=[dict(stop=t['stop'],instructions=t['instructions'])for t in stages]))
 if a.targets_only:print([dict(name=c['name'],stop=hex(ts[-1]['stop']),strict=ts[-1]['strict'])for c,ts in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'arm_vm_handoff.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_arm_vm_handoff_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,ts in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);t=ts[-1];private=lambda addr:STACK<=addr<STACK+0x8000
  def beats(rows):return[[mode,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for mode,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
  ga=beats(g['accesses']);ta=beats([row for target in ts for row in target['accesses']]);difference={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(addr)for addr in gm if not private(addr)and gm[addr]!=tm[addr]]
  save(co/(c['name']+'-difference.json'),dict(accesses=difference,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
  assert not difference and not ram,(c['name'],difference,ram[:24])
  assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
  assert not g['calls']and g['architecture_events']==[e for target in ts for e in target['architecture_events']]
  if not t['status']:
   assert g['result']['reached_layout']and not g['result']['returned']
   assert all(result['value']==target['frame']['x'][0]for result,target in zip(g['results'],ts))
  rows.append(dict(name=c['name'],status='PASS_LAYOUT_BOUNDARY'if not t['status']else'PASS_EXACT_DEPENDENCY',ordered_accesses=len(ga),RAM_bytes=sum(not private(addr)for addr in gm),
   new_original_words=sum(target['instructions']for target in ts if not target.get('cached_original_prefix')),composed_words=sum(target['instructions']for target in ts),
   stop=hex(t['stop']),strict=t['strict'],mem_size=hex(g['result']['mem_size']),root_va=hex(g['result']['root_va'])))
 checks=dict(status='PASS_SOFTWARE_ARM_VM_HANDOFF',cases=rows,native_boot_admission=False,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 save(co/'checks.json',checks);save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()

