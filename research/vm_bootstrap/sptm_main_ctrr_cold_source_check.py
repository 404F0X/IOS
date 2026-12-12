"""Same-cold-source CTRR return and the actual zero-AVAILABLE diagnostic."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect
from pathlib import Path
import sptm_main_arm_io_ctrr_check as prior
import sptm_boot_post_ctrr_relocated_check as post
from sptm_ctrr_cold_domain import POLICY,ColdRangeDomain,replay_original_cold
from vnode_reference_check import U,load,save,compressed

tail=prior.tail;fixups=tail.fixups;Q=tail.Q
SOURCE=Q/'sptm-main-arm-io-ctrr'
BRIDGE=Q/'sptm-ctrr-cold-source/masked-v1/source_adapter.so'

def fixture():
 c=prior.fixture();assert c==load(SOURCE/'lineage/input.json.gz')
 c.update(ctrr_cold_source_policy=POLICY,ctrr_maintenance_domain=copy.deepcopy(prior.ctrr.MAINTENANCE))
 c['helper_ranges']+=[[0x74efc,0x74f90],[0x74b00,0x74b20]]
 return c

def context(c,out):
 full,stages,parent=tail.read_parent(SOURCE/'lineage/producer/prefix')
 for key in ('plan','publication','complete_source_input'):assert full[key]==c[key],key
 full.update({k:copy.deepcopy(c[k])for k in('helper_ranges','ctrr_cold_source_policy','ctrr_maintenance_domain')})
 checkpoint=load(SOURCE/'target.json.gz');b=fixups.base(c)
 assert checkpoint['instructions']==9261 and checkpoint['status']==3 and checkpoint['stop']==b+0x766c0
 assert checkpoint['strict']==[[3,b+0x766c0,0xd518b000,0]]
 save(out/'saved-original-continuation.json',dict(status='PASS',raw_publication_and_plan_equal=True,source=str(SOURCE/'target.json.gz'),saved_original_words=checkpoint['instructions'],guest_words_reexecuted=0,source_state_imported_into_C=False))
 return full,stages,parent,checkpoint

def original(c,stages,parent,checkpoint,out):
 cold=replay_original_cold(c,stages,out);resume=copy.deepcopy(checkpoint)
 resume['strict_before_frame']=resume['frame']
 assert resume['architecture_events'][-1]['kind']==13 and not resume['architecture_events'][-1]['known']
 # That earlier policy stopped before retiring the MSR. Its attempted event
 # belongs to the preserved unknown case, not the newly declared policy.
 resume['architecture_events'].pop()
 text=inspect.getsource(prior.original)
 assert "'boundary=base(c)+0x74efc'"in text
 text=text.replace("'boundary=base(c)+0x74efc'","'boundary=base(c)+0x74f90'")
 text=text.replace('make_vendor=ctrr.vendor_domain','make_vendor=make_vendor')
 text=text.replace("return ns['original'](c,parent,out)","return ns['original'](c,parent,out,resume=resume)")
 ns=dict(vars(prior),resume=resume,make_vendor=lambda cc,w,d:ColdRangeDomain(cc,w,d,cold,BRIDGE))
 exec(compile(text,__file__+':actual-cold-continuation','exec'),ns)
 try:
  t=ns['original'](c,parent,out)
  t['seams']={**checkpoint['seams'],**t['seams']}
  t['cold_source_journal_replay_guest_words']=0
  return t
 finally:cold.source.close()

def reference(c,stages,out):
 lib=post.build(out/'post');serial=fixups.main.image.vr.pl.serial
 def vendor(ctx,cc,w,d):return ColdRangeDomain(cc,w,d,ctx['domain'],BRIDGE)
 def run(ctx):
  b=fixups.base(c);p=ctx['ctrr_result'];s=ctx['ctrr_state'];assert not p.status and p.stop==b+0x74efc and s.sp_known
  consumed=(1<<21)|(1<<28);assert s.known_mask&consumed==consumed
  rows=ctx['workspace_accesses'];paths=ctx['workspace_translated'];events=ctx['workspace_events'];errors=ctx['workspace_errors'];strict=ctx['workspace_strict'];calls=ctx['workspace_calls']
  start=[len(v)for v in(rows,paths,events,errors,strict,calls)];r=post.Result();bus=ctx['ctrr_bus'];invoke=ctx['ctrr_callbacks'][-1]
  lib.vm_sptm_boot_post_ctrr_at_reference(C.byref(bus),b,p.stop,s.x,s.sp,b+0x74f90,8,invoke,None,C.byref(r))
  if r.status and len(strict)==start[4]:strict.append([r.status,r.stop,r.missing,r.width])
  return copy.deepcopy(dict(scope='same-main-post-cold-ctrr',result=serial(r),entry_state=serial(s),accesses=rows[start[0]:],translated_accesses=paths[start[1]:],architecture_events=events[start[2]:],errors=errors[start[3]:],strict=strict[start[4]:],calls=calls[start[5]:],overlays=ctx['reader'].state()['overlays'],standard_pauth_keys={n:ctx['domain'].cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},architecture_bank=ctx['ctrr_vendor'].state()))
 return prior.reference(c,stages,out/'main-lineage',vendor_factory=vendor,continuation=run)

def composed(g):
 first=prior.find(g);last=first['continuation'];assert last['scope']=='same-main-post-cold-ctrr'
 data=copy.deepcopy(last)
 for k in('accesses','translated_accesses','architecture_events','errors','strict','calls'):data[k]=first[k]+last[k]
 data.update(arm_io=first['arm_io'],ctrr=first['ctrr'],arm_io_seam=first['arm_io_seam'],initial_state=first['entry_state'])
 return data

def compare(c,t,g,out):
 own=composed(g);r=own['result'];errors=list(own['errors']);diff={}
 for k in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys','architecture_bank'):
  a,z=t[k],own[k]
  if k=='architecture_bank':
   a,z=copy.deepcopy(a),copy.deepcopy(z)
   for bank in(a,z):
    # Host allocation addresses differ between independent executions.
    # Continuity of each actual handle is checked inside its own domain.
    first=bank['initial_ranges'].pop('handle');last=bank['range_state'].pop('handle')
    assert first==last and first
  if a!=z:
   errors.append(k)
   if isinstance(t[k],list)and k!='overlays':
    a,z=t[k],own[k];j=next((j for j,(x,y)in enumerate(zip(a,z))if x!=y),min(len(a),len(z)));diff[k]=dict(index=j,original=a[max(0,j-2):j+4],C=z[max(0,j-2):j+4],counts=[len(a),len(z)])
   else:diff[k]='different'
 if([v[:4]for v in t['strict']],t['status'],t['stop'])!=([v[:4]for v in own['strict']],r['status'],r['stop']):errors.append('strict/stop')
 p,q=t['pending'],own['calls']
 if len(p)!=len(q):errors.append('pending count')
 for a,z in zip(p,q):
  if any(a[k]!=z[k]for k in('pc','target','return_pc'))or any(z['defined_argument_mask']>>j&1 and a['arguments'][j]!=z['arguments'][j]for j in range(8)):errors.append('pending arguments')
 if not own['ctrr']['fields_written']==12 or own['ctrr']['status']or own['arm_io']['flag']!=0:errors.append('actual T8132 CTRR products')
 products=prior.descriptors.descriptor_products(c,own['overlays'])
 if r['descriptors_completed']!=0 or r['descriptor_calls']!=1 or r['available_pages']!=0 or products['count']!=20:errors.append('actual zero-AVAILABLE descriptor boundary')
 result=dict(status='FAIL'if errors else'PASS_SAME_COLD_SOURCE_CTRR_POST',errors=errors,total_original_scope_words=t['instructions'],new_original_words=t['newly_executed_words'],reused_original_current_scope_words=t['reused_current_scope_words'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18,19)for e in t['architecture_events']),source_vendor_events=sum(e['kind']in(11,13,14)for e in t['architecture_events']),all_mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),stop=hex(t['stop']),pending=t['pending'],ctrr=own['ctrr'],post=r,descriptor_count=products['count'],same_cold_source_handle=True,new_vendor_CPU_instances_at_CTRR=0,guest_words_reexecuted=0,hardware_enforcement='unknown',native_boot_admission=False)
 save(out/'difference.json',dict(errors=errors,difference=diff));save(out/'checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-ctrr-cold-source');p.add_argument('--reference-name',default='C-v1');p.add_argument('--prepare-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir()and BRIDGE.is_file()
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='same cold m1n1 source handle original masked-register cases can return from CTRR and reach actual post descriptor validation under an explicit software maintenance policy',expected='saved9261 original words resumed before unretired firstMSR; original source bank rebuilt only by own source-call journal; independent C same-live source/host consumes own12 fields, preserves firstAvail publication, and matches zero-AVAILABLE diagnostic from raw top=RAMend',reject='new vendor CPU atCTRR, Python range dictionary implementation, source-state assignment/import into C, native-enforcement claim, old guest rerun',hardware_enforcement='unknown',native_boot_admission=False))
 full,stages,parent,checkpoint=context(c,out);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(full,stages,parent,checkpoint,out))
 t=load(tp);print(dict(new_words=t['newly_executed_words'],scope_words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.prepare_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result

if __name__=='__main__':main()
