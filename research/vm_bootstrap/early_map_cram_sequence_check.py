"""Continue the original vm_map_init caller through its three real cram calls."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import early_map_cram_check as cr
from early_map_cram_check import B,KC,U,Bus,CPUProfile,Invoke,Call,compressed,load,save,memory,add,put,section
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

HERE=Path(__file__).resolve().parent
class Result(C.Structure):
 _fields_=[('pending',Call),('last_cram',cr.Result)]+[(n,U)for n in
  'stop missing width reads writes actions'.split()]+[
  ('zones',U*3),('elements',U*3),('pages',U),('stolen_delta',U),
  ('status',C.c_uint),('returned',C.c_uint),('completed_crams',C.c_uint)]

def original(c,words,decoded):
 return cr.original(c,words,decoded)

def reference(lib,c):
 text=inspect.getsource(cr.reference)
 old="lib.vm_early_map_cram_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['registers'][30],C.byref(cpu),c['profile'],invoke,None,C.byref(r))"
 new="lib.vm_early_map_cram_sequence_reference(C.byref(bus),(U*31)(*c['registers']),c['stop_pc'],C.byref(cpu),c['profile'],invoke,None,C.byref(r))"
 assert old in text
 ns=dict(vars(cr));ns['Result']=Result
 exec(compile(text.replace(old,new),__file__+':shared-Bus-adapter','exec'),ns)
 return ns['reference'](lib,c)

def prepare(a,k):
 parent=load(a.parent/'checkpoint.json.gz');f=parent['frame']
 assert f['pc']==B+0x8731890,hex(f['pc'])
 c=dict(name='real-vm-map-init-three-cram-caller',entry=f['pc'],registers=f['x'],sp=f['sp'],
  initial_q=f['q'],initial_nzcv=f['nzcv']<<28,stop_pc=0x110000,profile=1,
  blocks=copy.deepcopy(parent['blocks']),architecture=copy.deepcopy(parent['architecture']),
  cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False),
  private_ranges=[[f['sp']-0x200,f['sp']]],parent=str(a.parent/'checkpoint.json.gz'),
  original_constructor=parent,admissions=[],
  ABI='actual first cram call Frame from completed original four-zone constructors, plus explicit software zero-block CPU and cold C declarations',
  foreign_RAM=0,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 # These first-use C declarations precede every bitmap mutex acquisition.
 # The original constructors did not access either object; no producer value
 # or already-completed cramming result is admitted.
 cells=memory(c['blocks'])
 for addr,n,role in [(B+0xabe43b0,16,'zba_mtx cold first-use zero C declaration'),
   (B+0xab56ae8,8,'zone_pages_wired cold first-use zero C declaration')]:
  present=[addr+j in cells for j in range(n)]
  if all(present):continue
  assert not any(present),(hex(addr),'partial declaration')
  data,proof=section(k,addr,n);assert not any(data)
  add(c,addr,n);put(c,addr,0,n)
  c['admissions'].append(dict(address=hex(addr),bytes=n,role=role,source=proof))
 return c

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--parent',type=Path,default=Path('../../vm-early-map-constructor'))
 p.add_argument('--output',type=Path,default=Path('../../vm-early-map-cram-sequence'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=True);k=KC(a.kernel)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='actual completed four-zone constructor Frame can execute all three early crams, including the holes 512-element SIMD bitmap, and reach real stolen accounting',
  expected='real zone/bitmap/partial-list/counter production or first missing same-Bus input',
  eliminated_if='any allocator/metadata result must be supplied, or the actual pending first-call Frame is absent',
  CPU=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False),foreign_RAM=0,
  old_passed_scopes_reexecuted=0,source_parent=str(a.parent/'checkpoint.json.gz')))
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 windows=cr.WINDOWS+((0x873514c,0x8735220),)
 for lo,hi in windows:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 if not(out/'source.json').exists():save(out/'source.json',dict(windows=windows,
  words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],
  public_source='xnu10063.141.1 zalloc.c:2150..2186 and vm_map.c:1207..1256',
  software_CPU_contract='serialized PE, opaque function-return PAC and DCZID4/EL1 ZVA'))
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,prepare(a,k))
 c=load(ip);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,words,decoded))
 t=load(tp)
 if a.targets_only:
  print(dict(status='TARGET_STORED',words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
  str(HERE/'early_map_cram_sequence.c'),str(HERE/'early_map_cram.c'),
  str(HERE.parent/'vm_upl_lifetime/context_free.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_early_map_cram_sequence_reference.argtypes=[
  C.POINTER(Bus),C.POINTER(U),U,C.POINTER(CPUProfile),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 cp=co/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c))
 g=load(cp);private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
 ga=[r for r in g['accesses']if not private(r[2])];ta=[r for r in t['accesses']if not private(r[2])]
 diff={}
 if ga!=ta:
  j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  diff=dict(index=j,C=ga[max(0,j-2):j+6],original=ta[max(0,j-2):j+6],counts=[len(ga),len(ta)])
 gm,tm=memory(g['blocks']),memory(t['blocks'])
 ram=[hex(addr)for addr in gm if not private(addr)and gm[addr]!=tm[addr]]
 save(co/'difference.json',dict(accesses=diff,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
 assert not diff,diff
 assert not ram,ram[:24]
 r=g['result'];assert(r['status'],r['stop'])==(t['status'],t['stop'])
 assert g['strict']==t['strict'],(g['strict'],t['strict'])
 assert g['architecture_events']==t['architecture_events']and not t['Device']
 checks=dict(status='PASS_EARLY_MAP_CRAM_SEQUENCE',new_original_words=t['instructions'],
  completed_crams=r['completed_crams'],elements=r['elements'],pages=r['pages'],
  reads=sum(row[0]=='r'for row in ga),writes=sum(row[0]=='w'for row in ga),
  RAM_bytes=sum(not private(addr)for addr in gm),stop=hex(t['stop']),strict=t['strict'],
  actual_SIMD_bitmap_words=sum(pc in (B+0x8087724,B+0x8087728)for pc in t['trace']),
  DC_ZVA=sum(e.get('kind')=='dc_zva'for e in g['architecture_events']),
  old_passed_scopes_reexecuted=0,successful_callee_services=0)
 save(out/'checks.json',checks)
 compressed(out/'checkpoint.json.gz',dict(frame=t['frame'],blocks=t['blocks'],architecture=c['architecture'],
  cpu_profile=c['cpu_profile'],strict=t['strict'],source_target='target.json.gz',
  retained_original_caller=c['original_constructor']['retained_original_caller'],check=checks))
 print(checks)

def restore_checkpoint(directory):
 c=load(Path(directory)/'checkpoint.json.gz')
 return c,memory(c['blocks']),copy.deepcopy(c['frame']),copy.deepcopy(c['architecture'])
if __name__=='__main__':main()
