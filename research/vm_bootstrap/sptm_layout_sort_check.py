"""Live layout regions and actual authenticated small-array qsort return."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_layout_regions_check as previous
import sptm_qsort_large_relocated_check as qsort
from vnode_reference_check import U,Call,Bus,Action,Invoke,load,save,compressed
commit=previous.commit;live=previous.live;Q=live.Q;HERE=Path(__file__).resolve().parent
SOURCE=Q/'sptm-layout-regions';State=commit.State
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions rows comparisons swaps sort_calls'.split()]+[(n,C.c_uint)for n in('status','returned')]

def context(out,source_dir=SOURCE):
 c=copy.deepcopy(load(source_dir/'input.json.gz'));t=load(source_dir/'target.json.gz');B=live.fixups.base(c)
 assert t['status']==4 and t['stop']==B+0x6d014
 c['helper_ranges']+=copy.deepcopy(qsort.RANGES);c['qsort_BLRAA_known']=True
 c['qsort_return_pc']=B+0x89098;c['sort_scope']='same actual89094 BL88618 recipient, own signed comparator, genuine small-array qsort return'
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c,'changed raw input requires fresh output'
 _,_,receipt=qsort.bind(c);save(out/'source.json',receipt)
 stages,parent=live.boot.replay_prefix(c,out)
 save(out/'parent-checkpoint.json',dict(source=str(source_dir/'target.json.gz'),reused_original_words=t['instructions'],
  changed_inputs=['bind actual qsort closure','admit actual BLRAA on own active CPU'],new_raw_memory=0,
  comparator_source='this original regions PACIA / independent C regions PACIA',old_passed_guest_words_reexecuted=0,target_state_imported_into_C=False))
 return c,stages,parent,t

def original(c,parent,t,out):
 cc=copy.deepcopy(c);cc['helper_abi']=copy.deepcopy(c['layout_abi'])
 return qsort.original(cc,parent,out,resume=t)

def build(out):
 out.mkdir(parents=True,exist_ok=True);names=['sptm_boot_layout_sort.c','sptm_boot_layout_sort.h','sptm_boot_layout_regions.c','sptm_boot_layout_regions.h','sptm_boot_regions.c','sptm_boot_regions.h','sptm_io_sort.c','sptm_io_sort.h','sptm_qsort.c','sptm_qsort.h','sptm_qsort_large.c','sptm_qsort_large.h','sptm_qsort_median.c','sptm_qsort_median.h']
 for n in names:
  p=out/n
  if not p.exists():p.write_bytes((HERE/n).read_bytes())
  assert p.read_bytes()==(HERE/n).read_bytes(),'changed C requires fresh reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-fno-strict-aliasing','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in names if n.endswith('.c')],'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_layout_sort_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];return lib

def continuation(c,lib,*,next_step=None):
 serial=live.fixups.main.image.vr.pl.serial
 def run(h):
  B=live.fixups.base(c);assert not h['commit_result'].status and h['commit_result'].stop==B+0x89094
  groups=[h[k]for k in('helper_accesses','helper_translated','helper_events','helper_errors','helper_strict','helper_calls')];start=[len(v)for v in groups]
  old=h['helper_bus'];old_action=old.action
  @Action
  def action(opaque,kind,pc,operand,out):
   if kind in(21,22,23):return int(qsort.extra_action(kind,pc,operand,out,h))
   return old_action(opaque,kind,pc,operand,out)
  bus=Bus(old.opaque,old.read,old.physical,old.write,action);r=Result();s=State()
  lib.vm_sptm_boot_layout_sort_state_at_reference(C.byref(bus),B,B+0x89094,C.byref(h['commit_state']),8,h['helper_invoke'],None,C.byref(r),C.byref(s))
  if r.status and len(groups[4])==start[4]:groups[4].append([r.status,r.stop,r.missing,r.width])
  data=dict(scope='layout-real-sort',result=serial(r),final_state=serial(s),entry_state=serial(h['commit_state']),
   overlays=h['reader'].state()['overlays'],standard_pauth_keys={n:h['domain'].cpu.cpr_read(*enc)for n,enc in live.fixups.mmu.prior.KEY_ENCODINGS.items()})
  for key,group,j in zip(('accesses','translated_accesses','architecture_events','errors','strict','calls'),groups,start):data[key]=group[j:]
  data=copy.deepcopy(data)
  if next_step is not None:data['continuation']=next_step(dict(h,helper_bus=bus,layout_sort_result=r,layout_sort_state=s))
  return data
 return run

def reference(c,stages,out,*,next_step=None):
 lib=build(out/'sort');clib=commit.build(out/'commit');barriers=previous.serial_commit.domain.SerialDomain(c)
 return commit.source_workspace.reference(c,stages,out,continuation=commit.continuation(c,clib,
  barriers=barriers,continuation=continuation(c,lib,next_step=next_step)))
def composed(g):
 prefix=commit.composed(g);last=prefix['continuation'];assert last['scope']=='layout-real-sort';own=copy.deepcopy(last)
 for key in('accesses','translated_accesses','architecture_events','errors','strict','calls'):own[key]=prefix[key]+last[key]
 return own

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-layout-real-sort');p.add_argument('--source',type=Path,default=SOURCE);p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real qsort consumes same regions signed comparator and returns to89098 with active88770 frame',expected='no raw memory changes; original runs only new qsort words; C independently produces all inputs and swaps actual24B rows through authenticated callback',reject='semanticPC0sort, copiedtargetstate, resigned raw pointer at join, fake callee success or repeated old guest scope'))
 c,stages,parent,t=context(out,a.source);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,t,out))
 t=load(tp);print(dict(words=t['instructions'],new_words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 own=composed(load(cp));row=previous.compare(c,t,own,co,sorted_rows=True);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
if __name__=='__main__':main()
