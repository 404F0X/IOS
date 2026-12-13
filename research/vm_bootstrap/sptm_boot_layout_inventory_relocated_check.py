"""Inventory88D20..88F14 on its own live layout/MMU recipient.

The root integration runner already saved this exact new original scope.
This wrapper consumes that target; it never reexecutes the original guest.
"""
from __future__ import annotations
import argparse,copy,ctypes as C
from pathlib import Path
import sptm_layout_inventory_check as integrated
from vnode_reference_check import U,load,save,compressed
live=integrated.live;first=integrated.first;Q=live.Q
State=integrated.State;Result=integrated.Result
SOURCE=Q/'sptm-layout-inventory'
def fixture():
 """Only the exact raw input declaration, no completed state/overlays."""
 return copy.deepcopy(load(SOURCE/'input.json.gz'))
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return first.workspace.bind(c)
def bindlib(lib):return integrated.bindlib(lib)
def build(out):return integrated.build(Path(out))
def original(c,parent,out,*,resume=None):
 if resume is None:resume=load(integrated.SOURCE/'target.json.gz')
 return first.workspace.original(c,parent,out,resume=resume)
def rawcall(lib,h,*,state=None,base=None,pc=None):
 state=h['allocation_state']if state is None else state
 B=live.fixups.base(h['domain'].c)if base is None else base;r=Result();s=State()
 lib.vm_sptm_boot_layout_inventory_state_at_reference(C.byref(h['helper_bus']),B,
  B+0x88d20 if pc is None else pc,C.byref(state),8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s
def reference(lib,c,stages,out,*,continuation=None):
 serial=live.fixups.main.image.vr.pl.serial
 def run(h):
  previous=h['allocation_result'];B=live.fixups.base(c)
  assert previous.returned and not previous.status and previous.stop==B+0x88d20
  groups=[h[k]for k in('helper_accesses','helper_translated','helper_events','helper_errors','helper_strict','helper_calls')];start=[len(v)for v in groups]
  r,s=rawcall(lib,h)
  if r.status and len(groups[4])==start[4]:groups[4].append([r.status,r.stop,r.missing,r.width])
  data=dict(scope='layout-inventory',result=serial(r),final_state=serial(s),entry_state=serial(h['allocation_state']),
   overlays=h['reader'].state()['overlays'],standard_pauth_keys={n:h['domain'].cpu.cpr_read(*enc)for n,enc in live.fixups.mmu.prior.KEY_ENCODINGS.items()})
  for key,group,j in zip(('accesses','translated_accesses','architecture_events','errors','strict','calls'),groups,start):data[key]=group[j:]
  data=copy.deepcopy(data)
  if continuation is not None:data['continuation']=continuation(dict(h,inventory_result=r,inventory_state=s))
  return data
 return first.reference(c,stages,out,continuation=run)
def compare(c,t,g,out):return integrated.compare(c,t,g,out)
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-layout-inventory-relocated');p.add_argument('--reference-name',default='C-v1');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='the same recipient after actual first allocation publishes sparse/root/second-root/pool2 inventory,254 freelist nodes and10 checked clears at88F14',expected='new actual88D20..88F14 scope was saved by root before C; independent raw/MMU/layout/allocator C then matches all ordered VA/PA/actions/privateRAM and known CPU',reject='target Frame/RAM/key input to C, guest prefix rerun, child success callback, fabricated page inventory or difference',native_boot_admission=False,original_scope_already_saved=str(SOURCE/'target.json.gz')))
 c,stages,parent,checkpoint=integrated.context(out);del parent,checkpoint
 assert c==fixture(),'root target and independent C must use identical raw input'
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 t=load(SOURCE/'target.json.gz');save(out/'target-source.json',dict(source=str(SOURCE/'target.json.gz'),new_scope_words=t['newly_executed_words'],total_scope_words=t['instructions'],guest_words_executed_by_this_checker=0,target_state_imported_into_C=False))
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(build(co/'inventory'),c,stages,co))
 result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result
if __name__=='__main__':main()
