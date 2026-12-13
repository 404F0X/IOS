"""Actual post-qsort phase publication using the live source-workspace node."""
from __future__ import annotations
import argparse,copy,ctypes as C
from pathlib import Path
import sptm_layout_sort_check as previous
import sptm_boot_switch_relocated_check as switch
from vnode_reference_check import Bus,Action,load,save,compressed
live=previous.live;Q=live.Q;SOURCE=Q/'sptm-layout-real-sort'
RANGES=[[0x89098,0x893a4],[0x89be0,0x89c40],[0x89d10,0x89d58],[0x726a0,0x72924],[0x6be10,0x6bef8],[0x6dc94,0x6dc9c]]

def context(out,source_dir=SOURCE):
 c=copy.deepcopy(load(source_dir/'input.json.gz'));t=load(source_dir/'target.json.gz');B=live.fixups.base(c)
 assert not t['status']and t['stop']==B+0x89098
 c['layout_abi']['ret']=B+0x893a4;c['helper_ranges']+=copy.deepcopy(RANGES)
 c['switch_atomic_domain']=copy.deepcopy(switch.ATOMIC_DOMAIN)
 c['switch_scope']='same live layout after real qsort; actual phase publication and unchanged BootKC-rs-only node'
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c,'changed raw input requires fresh output'
 _,_,receipt=switch.bind(c);save(out/'source.json',receipt);stages,parent=live.boot.replay_prefix(c,out)
 save(out/'parent-checkpoint.json',dict(source=str(source_dir/'target.json.gz'),reused_original_words=t['instructions'],
  changed_inputs=['bound post-sort words','later stop','explicit serial release-atomic domain'],raw_memory_changes=0,
  raw_node_unchanged='BootKC-rs only; SPTM-ro not supplied',old_passed_guest_words_reexecuted=0,target_state_imported_into_C=False))
 return c,stages,parent,t

def original(c,parent,t,out):
 cc=copy.deepcopy(c);cc['helper_abi']=copy.deepcopy(c['layout_abi'])
 return switch.original(cc,parent,out,resume=t)

def continuation(c,lib):
 serial=live.fixups.main.image.vr.pl.serial
 def run(h):
  B=live.fixups.base(c);assert not h['layout_sort_result'].status and h['layout_sort_result'].stop==B+0x89098
  groups=[h[k]for k in('helper_accesses','helper_translated','helper_events','helper_errors','helper_strict','helper_calls')];start=[len(v)for v in groups]
  old=h['helper_bus'];old_action=old.action
  @Action
  def action(opaque,kind,pc,operand,out):
   if kind==11:return int(switch.extra_action(kind,pc,operand,out,h))
   return old_action(opaque,kind,pc,operand,out)
  bus=Bus(old.opaque,old.read,old.physical,old.write,action);r=switch.Result();s=switch.State()
  entry=switch.State.from_buffer_copy(h['layout_sort_state'])
  lib.vm_sptm_boot_switch_state_at_reference(C.byref(bus),B,B+0x89098,C.byref(entry),8,h['helper_invoke'],None,C.byref(r),C.byref(s))
  if r.status and len(groups[4])==start[4]:groups[4].append([r.status,r.stop,r.missing,r.width])
  data=dict(scope='layout-switch',result=serial(r),final_state=serial(s),entry_state=serial(h['layout_sort_state']),
   overlays=h['reader'].state()['overlays'],standard_pauth_keys={n:h['domain'].cpu.cpr_read(*enc)for n,enc in live.fixups.mmu.prior.KEY_ENCODINGS.items()})
  for key,group,j in zip(('accesses','translated_accesses','architecture_events','errors','strict','calls'),groups,start):data[key]=group[j:]
  return copy.deepcopy(data)
 return run
def reference(c,stages,out):return previous.reference(c,stages,out,next_step=continuation(c,switch.build(out/'switch')))
def composed(g):
 prefix=previous.composed(g);last=prefix['continuation'];assert last['scope']=='layout-switch';own=copy.deepcopy(last)
 for key in('accesses','translated_accesses','architecture_events','errors','strict','calls'):own[key]=prefix[key]+last[key]
 return own

def compare(c,t,own,out):
 r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={};B=live.fixups.base(c)
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    j=next((i for i,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));diff[key]=dict(index=j,original=a[max(0,j-2):j+4],C=b[max(0,j-2):j+4],counts=[len(a),len(b)])
   else:diff[key]='different'
 if(t['status'],t['stop'],[v[:4]for v in t['strict']])!=(r['status'],r['stop'],[v[:4]for v in own['strict']]):errors.append('strict/stop')
 p=r['pending'];expected=t['pending']
 if len(expected)!=1 or any(p[k]!=expected[0][k]for k in('pc','target','return_pc')):errors.append('pending call')
 elif any(p['arguments'][i]!=expected[0]['arguments'][i]for i in range(8)if p['defined_argument_mask']>>i&1):errors.append('pending arguments')
 if own['calls']!=[p]:errors.append('diagnostic invocation')
 f=t['strict_before_frame']if t['status']in(1,2,3)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if r['phase_flags']!=0x173 or r['converted']or r['returned']or p['pc']!=B+0x72904 or p['target']!=B+0x94a44:errors.append('source node missing-SPTM-ro boundary')
 row=dict(status='FAIL'if errors else'PASS_LAYOUT_PHASE_MISSING_SOURCE_PROPERTY',errors=errors,
  new_original_words=t['newly_executed_words'],total_original_scope_words=t['instructions'],ordered_accesses=len(t['accesses']),
  mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),PAuth_events=sum(e['kind']in(16,17,18,19,21,22,23)for e in t['architecture_events']),
  phase_flags=hex(r['phase_flags']),converted=r['converted'],known_mask=hex(s['known_mask']),SP_known=bool(s['sp_known']),stop=hex(r['stop']),
  pending=p,old_passed_guest_words_reexecuted=0,target_state_imported_into_C=False,actual_main_caller_continuity=False,native_boot_admission=False)
 save(out/'difference.json',dict(errors=errors,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-layout-switch');p.add_argument('--source',type=Path,default=SOURCE);p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual post-sort stage commits phase then consumes the unchanged source workspace ADT node',expected='phase173 precedes requiredSPTM-ro lookup and actual72904 diagnostic; same RAM/VA-PA/PAuth/pending/knownCPU',reject='add missing query input after execution, targetstate import, hidden native data or helperreturn invented'))
 c,stages,parent,t=context(out,a.source);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,t,out))
 t=load(tp);print(dict(words=t['instructions'],new_words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 row=compare(c,t,composed(load(cp)),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
if __name__=='__main__':main()
