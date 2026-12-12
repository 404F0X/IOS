"""Resume the same software arm_vm_init with independently recomputed inputs."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,types
from pathlib import Path
import arm_vm_offsets_check as offsets
import arm_vm_bootkc_composed_check as previous
import arm_vm_protection_check as prot
import arm_vm_layout_check as layout
import arm_vm_handoff_check as handoff
import kernel_collection_check as kc
import pe_bootstrap_check as pe
import bootkc_ranges_check as boot
from vnode_reference_check import B,KC,U,Bus,Invoke,load,save,compressed,memory,put
from early_map_inventory_check import replay_read_proof
from early_map_zone_check import section
HERE=Path(__file__).resolve().parent

def prefixes(q):
 return [load(q/'bootkc-dt-ranges'/'five-ranges-real-fixup-and-cache-fixup-target.json.gz')]+prot.prefixes(q,q/'arm-vm-protection'/'software')+[
  load(q/'arm-vm-protection'/'software'/'target.json.gz'),load(q/'arm-vm-bootkc-composed'/'software'/'range-target.json.gz')]

def prepare(k,a):
 out=a.output;parent=a.q/'arm-vm-bootkc-composed'/'software';c=load(parent/'producer-input.json.gz')
 # These fresh globals were previously untouched caller-owned raw storage.
 # The next actual consumer requires their true cold declaration instead.
 raw,source=section(k,B+0x79d9050,16);assert raw==bytes(16)
 put(c,B+0x79d9050,0,8);put(c,B+0x79d9058,0,8)
 c['offsets_cold_input']=dict(address=hex(B+0x79d9050),bytes=16,data=raw.hex(),source=source,
  reason='new earlier cold AuxKC declaration; no prior scope reads or writes these slots')
 offsets.declare_inputs(k,c);compressed(out/'producer-input.json.gz',c)
 work=copy.deepcopy(c);proofs=[]
 for i,t in enumerate(prefixes(a.q)):
  p=replay_read_proof(work,t['accesses']);proofs.append(dict(stage=i,accesses=len(p),original_words_reexecuted=0))
 f=load(parent/'checkpoint.json.gz')['frame'];assert f['pc']==offsets.ENTRY
 assert f['x'][21]==B+0x700c000 and f['x'][23]==B+0x79d9000
 p=offsets.abi(c,frame=f);p.update(blocks=work['blocks'],stop_pc=offsets.AFTER)
 compressed(out/'offsets-input.json.gz',p);save(out/'prefix-read-proof.json',proofs)

def reference(a,lib,c,p):
 old=types.SimpleNamespace(q=a.q,case='software',output=a.q/'arm-vm-bootkc-composed'/'software')
 g0=previous.reference(old,lib,c,load(old.output/'range-input.json.gz'))
 assert not g0['status']and g0['stop']==offsets.ENTRY
 own=copy.deepcopy(p);own['blocks']=g0['blocks']
 # These two caller values come from immutable ADR producers in arm_vm_init;
 # no live register result from another component or CPU bank is supplied.
 own['registers'][21]=B+0x700c000;own['registers'][23]=B+0x79d9000
 g=prot.protection_reference(lib,own,'vm_arm_vm_offsets_reference',offsets.Result)
 g['accesses']=g0['accesses']+g['accesses'];g['architecture_events']=g0['architecture_events']+g['architecture_events']
 return g

def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--output',type=Path,default=Path('../../arm-vm-offsets-composed'))
 ap.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 ap.add_argument('--targets-only',action='store_true');ap.add_argument('--reference-name',default='C');a=ap.parse_args()
 a.q=a.output.parent;a.output/='missing-debug';out=a.output;out.mkdir(parents=True,exist_ok=True);k=KC(a.kernel);w,d,r=offsets.bind(k)
 if not(out/'source.json').exists():save(out/'source.json',r)
 if not(out/'offsets-input.json.gz').exists():prepare(k,a)
 c=load(out/'producer-input.json.gz');p=load(out/'offsets-input.json.gz');tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,layout.original(p,w,d))
 t=load(tp)
 if a.targets_only:print(dict(instructions=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=['arm_vm_offsets.c','arm_vm_protection.c','arm_vm_layout.c','arm_vm_handoff.c','kernel_collection.c','macho_query.c','secure_dt.c','pe_bootstrap.c','bootkc_ranges.c']
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,typ in[('arm_vm_handoff',handoff.Result),('arm_vm_layout',layout.Result),('kernel_collection',kc.Result),('pe_bootstrap',pe.Result),('arm_vm_protection',prot.Result),('bootkc_ranges',boot.Result),('arm_vm_offsets',offsets.Result)]:
  getattr(lib,'vm_'+name+'_reference').argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(typ)]
 cp=co/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(a,lib,c,p))
 g=load(cp);pre=prefixes(a.q)
 slots=[(p['sp']+0x38,p['sp']+0x60),(p['sp']-0xb0+0x28,p['sp']-0xb0+0x50)]
 private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
 def public(pc,addr):
  if not private(addr):return True
  if pc in(B+0x814ffb4,B+0x8150550):return p['sp']+0x38<=addr<p['sp']+0x48
  return (B+0x8150e04<=pc<B+0x8151a08 or B+0x8700000<=pc<B+0x8702000)and any(lo<=addr<hi for lo,hi in slots)
 def beats(rows):return[[m,pc,addr+j,min(8,n-j),data[2*j:2*(j+min(8,n-j))]]for m,pc,addr,n,data in rows if public(pc,addr)for j in range(0,n,8)]
 ta=beats([row for s in pre+[t]for row in s['accesses']]);ga=beats(g['accesses']);diff={}
 if ta!=ga:
  i=next((i for i,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));diff=dict(index=i,original=ta[max(0,i-2):i+6],C=ga[max(0,i-2):i+6],counts=[len(ta),len(ga)])
 gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(addr)for addr in tm if not private(addr)and gm[addr]!=tm[addr]]
 save(co/'difference.json',dict(accesses=diff,RAM=ram[:24],C=g['result'],original_strict=t['strict']))
 assert not diff and not ram,(diff,ram[:24])
 assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict'])
 assert not t['Device']and g['architecture_events']==[e for s in pre+[t]for e in s['architecture_events']]
 checks=dict(status='PASS_SAME_BUS_VM_OFFSETS_CONTINUATION',new_original_words=t['instructions'],
  reused_prefix_words=sum(s['instructions']for s in pre),composed_words=sum(s['instructions']for s in pre)+t['instructions'],
  ordered_public_accesses=len(ta),applicable_RAM_bytes=sum(not private(addr)for addr in tm),strict=t['strict'],
  sane_size=g['result']['sane_size'],max_mem=g['result']['max_mem'],native_boot_admission=False,successful_callee_services=0)
 save(out/'checks.json',checks);compressed(out/'checkpoint.json.gz',dict(frame=t['strict_before_frame']if t['strict']and t['strict'][0][0]in(1,2,3)else t['frame'],
  blocks=t['blocks'],architecture=p['architecture'],native_boot_admission=False));print(checks)
if __name__=='__main__':main()
