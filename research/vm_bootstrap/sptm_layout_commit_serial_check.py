"""Complete live descriptor commits in an explicit serialized software domain."""
from __future__ import annotations
import argparse,copy
from pathlib import Path
import sptm_layout_commit_check as commit
import sptm_boot_barriers as domain
from vnode_reference_check import load,save,compressed
live=commit.live;Q=live.Q;SOURCE=Q/'sptm-layout-commit'

def context(out,source_dir=SOURCE):
 c=copy.deepcopy(load(source_dir/'input.json.gz'));t=load(source_dir/'target.json.gz');B=live.fixups.base(c)
 assert t['strict'][0][:4]==[3,B+0x88208,0xd5033bbf,0]
 c['leaf_commit_barrier_domain']=copy.deepcopy(domain.PROFILE);c['barrier_image_base']=B
 c['commit_scope']='same source workspace/layout recipient; explicit serial Normal-RAM domain completes descriptor commits to89094'
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c,'changed raw input requires fresh output'
 _,_,receipt=commit.source_workspace.bind(c);save(out/'source.json',receipt)
 stages,parent=live.boot.replay_prefix(c,out)
 save(out/'parent-checkpoint.json',dict(source=str(source_dir/'target.json.gz'),
  reused_original_words=t['instructions'],new_raw_memory=0,
  changed_inputs=['explicit serial software barrier domain'],old_passed_guest_words_reexecuted=0,
  native_hardware_completion=False,target_RAM_or_CPU_imported_into_C=False))
 return c,stages,parent,t

def reference(c,stages,out):
 lib=commit.build(out/'commit');barriers=domain.SerialDomain(c)
 return commit.source_workspace.reference(c,stages,out,
  continuation=commit.continuation(c,lib,barriers=barriers))

def original_events(c,t,out):
 """Repair the retained logger's duplicate event, without executing code."""
 events=t['architecture_events'];own=[];removed=[];j=0;sites=domain.SerialDomain(c).sites
 while j<len(events):
  e=events[j]
  if e['kind']==11 and 'value'in e:
   assert e['known']and sites.get(e['pc'])==e['operand']
   assert j+1<len(events)and events[j+1]==e,'unexpected original event shape'
   fixed=copy.deepcopy(e);del fixed['value'];own.append(fixed);removed.append(j+1);j+=2
  else:own.append(copy.deepcopy(e));j+=1
 if not removed:return t
 assert len(removed)==6
 for pc in sites:assert sum(e['kind']==11 and e['pc']==pc for e in own)==t['trace'].count(pc)==3
 corrected=copy.deepcopy(t);corrected['architecture_events']=own
 compressed(out/'target-architecture.json.gz',corrected)
 save(out/'event-normalization.json',dict(
  cause='barrier logger reused the generic PAuth event variable; common post-step appended it a second time and added X17 as value',
  source='target.json.gz',normalized='target-architecture.json.gz',removed_duplicate_indices=removed,
  instructions_CPU_RAM_accesses_and_keys_unchanged=True,guest_words_reexecuted=0,C_reexecutions=0,
  admission='each pair identical and bound site/word verified; each normalized site count equals its actual original trace count'))
 return corrected

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-layout-commit-serial-isolated')
 p.add_argument('--source',type=Path,default=SOURCE);p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true')
 p.add_argument('--saved-original',type=Path)
 p.add_argument('--saved-reference',type=Path)
 a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='the existing serialized Normal-RAM model admits only relocated leaf DMB/ISB, allowing all descriptors to commit on the same live recipient',
  expected='original resumes its own strict DMB snapshot, both sides retire matching barrier epochs and return to active layout89094 with full RAM/VA-PA/PAuth/knownCPU equality',
  reject='hardware or DMA completion imported, new memory/roots supplied, original state imported into C or old passed guest words replayed',
  profile=domain.PROFILE,native_boot_admission=False))
 c,stages,parent,t=context(out,a.source);tp=out/'target.json.gz'
 if not tp.exists():
  if a.saved_original is not None:
   prior=load(a.saved_original/'input.json.gz');expected=copy.deepcopy(c)
   expected['barrier_domain']=expected.pop('leaf_commit_barrier_domain')
   assert prior==expected,'only the leaf/ancestor policy namespace may differ'
   reused=load(a.saved_original/'target.json.gz');assert not reused['status']and reused['stop']==live.fixups.base(c)+0x89094
   compressed(tp,reused)
   save(out/'original-reuse.json',dict(source=str(a.saved_original/'target.json.gz'),
    scope='original resumes identical strict parent; identical leaf profile and bound suffix words',
    fixed='leaf profile uses its own configuration key; ancestor retains its original profile',
    reused_new_original_words=reused['newly_executed_words'],guest_words_reexecuted=0,
    target_state_used_by_C=False))
  else:compressed(tp,commit.original(c,parent,t,out,serialized=True))
 t=original_events(c,load(tp),out);print(dict(words=t['instructions'],new_words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():
  if a.saved_reference is not None:
   assert a.saved_reference.parent.parent.resolve()==out.resolve()and a.saved_reference.name=='C.json.gz'
   compressed(cp,load(a.saved_reference))
   save(co/'reuse.json',dict(source=str(a.saved_reference),same_raw_input=str(out/'input.json.gz'),
    changed='original architecture-event logger normalization only',C_reexecutions=0,guest_words_reexecuted=0))
  else:compressed(cp,reference(c,stages,co))
 own=commit.composed(load(cp));result=commit.compare(c,t,own,co,serialized=True)
 result['barrier_events']=[e for e in own['architecture_events']if e['kind']==11]
 save(co/'checks.json',result);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result
if __name__=='__main__':main()
