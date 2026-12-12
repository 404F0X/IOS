"""Same software Bus: actual pointer producer, PE/VM protection and BootKC DT."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import arm_vm_protection_check as prot
import arm_vm_layout_check as layout
import arm_vm_handoff_check as handoff
import kernel_collection_check as kc
import pe_bootstrap_check as pe
import bootkc_ranges_check as boot
from vnode_reference_check import B,KC,U,Bus,Invoke,load,save,compressed,memory
from early_map_inventory_check import replay_read_proof
HERE=Path(__file__).resolve().parent

def prepare(a,k):
 out=a.output;parent=a.q/'arm-vm-protection'/a.case
 c=load(parent/'producer-input.json.gz');boot.declare_inputs(k,c)
 c.update(native_boot_admission=False,native_complete_fixups=False)
 compressed(out/'producer-input.json.gz',c);working=copy.deepcopy(c)
 fa=boot.abi(c,boot.FIXUP)
 old=load(a.q/'bootkc-dt-ranges'/'five-ranges-real-fixup-and-cache-fixup-input.json.gz')
 assert all(fa[key]==old[key]for key in('entry','registers','sp','initial_q','initial_nzcv','stop_pc'))
 fix=load(a.q/'bootkc-dt-ranges'/'five-ranges-real-fixup-and-cache-fixup-target.json.gz')
 proof=replay_read_proof(working,fix['accesses']);proofs=[dict(stage='804-node-source-page',accesses=len(proof),original_words_reexecuted=0,entry_CPU_equal=True)]
 for i,t in enumerate(prot.prefixes(a.q,parent)+[load(parent/'target.json.gz')]):
  p=replay_read_proof(working,t['accesses']);proofs.append(dict(stage=i,accesses=len(p),original_words_reexecuted=0))
 old=load(parent/'target.json.gz');assert not old['status'];f=old['frame'];assert f['pc']==boot.ENTRY
 inp=copy.deepcopy(c);inp.update(entry=boot.ENTRY,registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
  stop_pc=boot.BOUNDARY,blocks=working['blocks'],architecture={})
 compressed(out/'range-input.json.gz',inp);save(out/'prefix-read-proof.json',proofs)

def reference(a,lib,c,p):
 parent=a.q/'arm-vm-protection'/a.case
 own=copy.deepcopy(c);own.update(boot.abi(c,boot.FIXUP));fix=prot.protection_reference(lib,own,'vm_bootkc_ranges_reference',boot.Result)
 assert not fix['status']and fix['stop']==boot.FIXUP_END
 recipient=copy.deepcopy(c);recipient['blocks']=fix['blocks']
 lc=load(a.q/'arm-vm-layout'/'collection-adjust-layout-input.json.gz');g=layout.reference(lib,recipient,lc)
 assert g['strict']==[[4,prot.ENTRY,prot.ENTRY,0]]
 accesses=fix['accesses']+g['accesses'];events=fix['architecture_events']+g['architecture_events'];results=[fix['result']]
 for source,symbol,typ in[(parent/'pe-input.json.gz','vm_pe_bootstrap_reference',pe.Result),
  (parent/'protection-input.json.gz','vm_arm_vm_protection_reference',prot.Result),
  (a.output/'range-input.json.gz','vm_bootkc_ranges_reference',boot.Result)]:
  own=load(source);own['blocks']=g['blocks'];g=prot.protection_reference(lib,own,symbol,typ)
  accesses+=g['accesses'];events+=g['architecture_events'];results.append(g['result'])
  if g['status']:break
 g.update(accesses=accesses,architecture_events=events,stage_results=results);return g

def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--case',choices=['software','template'],default='software')
 ap.add_argument('--output',type=Path,default=Path('../../arm-vm-bootkc-composed'))
 ap.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 ap.add_argument('--targets-only',action='store_true');ap.add_argument('--reference-name',default='C');a=ap.parse_args()
 a.q=a.output.parent;a.output/=a.case;out=a.output;out.mkdir(parents=True,exist_ok=True)
 k=KC(a.kernel);w,d,r=boot.bind(k)
 if not(out/'source.json').exists():save(out/'source.json',r)
 if not(out/'range-input.json.gz').exists():prepare(a,k)
 c=load(out/'producer-input.json.gz');p=load(out/'range-input.json.gz');tp=out/'range-target.json.gz'
 if not tp.exists():compressed(tp,layout.original(p,w,d))
 t=load(tp)
 if a.targets_only:print(dict(instructions=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=['arm_vm_protection.c','arm_vm_layout.c','arm_vm_handoff.c','kernel_collection.c','macho_query.c','secure_dt.c','pe_bootstrap.c','bootkc_ranges.c']
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,typ in[('arm_vm_handoff',handoff.Result),('arm_vm_layout',layout.Result),('kernel_collection',kc.Result),('pe_bootstrap',pe.Result),('arm_vm_protection',prot.Result),('bootkc_ranges',boot.Result)]:
  getattr(lib,'vm_'+name+'_reference').argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(typ)]
 cp=co/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(a,lib,c,p))
 g=load(cp);parent=a.q/'arm-vm-protection'/a.case
 pre=[load(a.q/'bootkc-dt-ranges'/'five-ranges-real-fixup-and-cache-fixup-target.json.gz')]+prot.prefixes(a.q,parent)+[load(parent/'target.json.gz')]
 escaped=[(p['sp']+0x4c,p['sp']+0x60),(p['sp']-0xb0+0x28,p['sp']-0xb0+0x50)]
 private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
 def public(pc,addr):
  if not private(addr):return True
  if not(prot.ENTRY<=pc<B+0x8151a08 or boot.ENTRY<=pc<boot.BOUNDARY or B+0x8700000<=pc<B+0x8702000):return False
  return any(lo<=addr<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,addr+j,min(8,n-j),data[2*j:2*(j+min(8,n-j))]]for m,pc,addr,n,data in rows if public(pc,addr)for j in range(0,n,8)]
 ta=beats([row for s in pre+[t]for row in s['accesses']]);ga=beats(g['accesses']);diff={}
 if ta!=ga:
  j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));diff=dict(index=j,original=ta[max(0,j-2):j+7],C=ga[max(0,j-2):j+7],counts=[len(ta),len(ga)])
 gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(addr)for addr in tm if not private(addr)and gm[addr]!=tm[addr]]
 save(co/'difference.json',dict(accesses=diff,RAM=ram[:24],C=g['result'],original_strict=t['strict']))
 assert not diff and not ram,(diff,ram[:24])
 assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict'])
 assert not g['calls']and not t['pending']and not t['Device']and g['architecture_events']==[e for s in pre+[t]for e in s['architecture_events']]
 assert not t['status']and t['frame']['pc']==boot.BOUNDARY and not g['result']['returned']
 val=lambda addr,n:int.from_bytes(bytes(gm[addr+j]for j in range(n)),'little')
 assert val(boot.OUTPAGES,4)==g['result']['total_pages']and val(boot.OUTCOUNT,4)==g['result']['range_count']
 if a.case=='software':assert g['result']['range_count']==5 and g['result']['total_pages']==7
 checks=dict(status='PASS_SAME_BUS_POINTER_ARGS_PE_VM_PROTECTION_BOOTKC',case=a.case,new_original_words=t['instructions'],
  reused_prefix_words=sum(s['instructions']for s in pre),composed_words=sum(s['instructions']for s in pre)+t['instructions'],
  ordered_public_accesses=len(ta),applicable_RAM_bytes=sum(not private(addr)for addr in tm),
  range_count=g['result']['range_count'],total_pages=g['result']['total_pages'],stop=hex(t['stop']),native_boot_admission=False,
  native_complete_fixups=False,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 save(out/'checks.json',checks);compressed(out/'checkpoint.json.gz',dict(frame=t['frame'],blocks=t['blocks'],architecture=p['architecture'],
  native_boot_admission=False,source_target='range-target.json.gz',C_source=cp.name));print(checks)
if __name__=='__main__':main()
