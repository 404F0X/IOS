"""Own source top and actual main callers through cold CTRR into layout."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,traceback
from pathlib import Path
import sptm_main_source_top_check as top
import sptm_post_layout_state_check as layout
from vnode_reference_check import U,load,save,compressed

cold=top.cold;tail=top.tail;entropy=top.entropy;fixups=top.fixups;Q=top.Q
FIRST=Q/'sptm-main-source-top';OLD=Q/'sptm-main-arm-io-ctrr/lineage'

def fixture():
 c=load(FIRST/'input.json.gz');c=copy.deepcopy(c)
 c['helper_ranges']+=[[0x88770,0x88a78],[0x87a74,0x87b68]]
 c['source_layout_connection']='actual main continuation from source-top first entropy; own20 descriptors, coldCTRR state and post BL88770 on same recipient'
 return c

def predecessor(c,out):
 # Passed own-original predecessor, with the new source writes still present.
 # The saved architecture is used only by the original continuation runner.
 _,stages,_=tail.read_parent(OLD/'producer/prefix')
 et=load(FIRST/'first-entropy-target.json.gz');parent=top.after(stages[-1],et)
 ts=[load(FIRST/p)for p in('copy-target.json.gz','DT-target.json.gz','header-target.json.gz','first-entropy-target.json.gz')]
 save(out/'predecessor.json',dict(status='PASS',source=str(FIRST/'C-v1/checks.json'),own_original_parent=str(FIRST/'first-entropy-target.json.gz'),already_passed_new_copy_words=245,already_passed_read_proved_words=1863,old_guest_words_executed=0,source_top=hex(c['source_top_constraint']),C_uses_saved_parent=False))
 return stages,parent,ts

def prepare(c,out):
 stages,parent,first=predecessor(c,out);targets=[]
 for label,path in [('tail',FIRST/'layout/tail-target.json.gz'),('workspace',OLD/'workspace-target.json.gz'),('range',OLD/'range-target.json.gz'),('descriptors',OLD/'target.json.gz'),('arm-io-ctrr-prefix',cold.SOURCE/'target.json.gz')]:
  tp=out/(label+'-target.json.gz');proof=out/(label+'-read-proof.json')
  if tp.exists()and proof.exists():
   assert load(proof)['status']=='PASS';t=load(tp)
  elif label=='tail':
   p=load(FIRST/'layout/tail-read-proof.json');assert p['status']=='PASS'and p['words']==914
   t=load(path);compressed(tp,t);save(proof,dict(p,source=str(FIRST/'layout/tail-read-proof.json'),passed_proof_reused=True))
  else:t=top.replay(c,parent,load(path),out,label)
  targets.append(t)
  if label!='arm-io-ctrr-prefix':parent=top.after(parent,t)
  print(dict(proved=label,words=t['instructions']),flush=True)
 return stages,parent,first,targets

def original(c,stages,parent,checkpoint,out):
 source=cold.replay_original_cold(c,stages,out);resume=copy.deepcopy(checkpoint)
 resume['strict_before_frame']=copy.deepcopy(resume['frame'])
 assert resume['architecture_events'][-1]['kind']==13 and not resume['architecture_events'][-1]['known']
 resume['architecture_events'].pop()
 text=inspect.getsource(cold.prior.original)
 text=text.replace('boundary=base(c)+0x74efc','boundary=base(c)+0x88a78')
 text=text.replace('make_vendor=ctrr.vendor_domain','make_vendor=make_vendor')
 text=text.replace("return ns['original'](c,parent,out)","return ns['original'](c,parent,out,resume=resume)")
 ns=dict(vars(cold.prior),resume=resume,make_vendor=lambda cc,w,d:cold.ColdRangeDomain(cc,w,d,source,cold.BRIDGE))
 exec(compile(text,__file__+':actual-source-top-cold-layout','exec'),ns)
 try:
  t=ns['original'](c,parent,out);t['seams']={**checkpoint['seams'],**t['seams']};return t
 finally:source.source.close()

def reference(c,stages,out,*,continuation=None,copy_source=None,dt_reference=None):
 lib=layout.build(out/'post-layout');serial=fixups.main.image.vr.pl.serial
 def vendor(ctx,cc,w,d):return cold.ColdRangeDomain(cc,w,d,ctx['domain'],cold.BRIDGE)
 def run(ctx):
  p=ctx['ctrr_result'];s=ctx['ctrr_state'];assert not p.status and p.stop==fixups.base(c)+0x74efc
  rows=ctx['workspace_accesses'];paths=ctx['workspace_translated'];events=ctx['workspace_events'];errors=ctx['workspace_errors'];strict=ctx['workspace_strict'];calls=ctx['workspace_calls']
  start=[len(v)for v in(rows,paths,events,errors,strict,calls)];r=layout.Result();state=layout.State()
  # Both public C APIs expose sptm_boot_allocate_state. Their Python wrappers
  # declare separate ctypes classes; borrow the same object through its type.
  assert C.sizeof(s)==C.sizeof(layout.State)
  lib.vm_sptm_post_layout_state_at_reference(C.byref(ctx['ctrr_bus']),fixups.base(c),p.stop,C.cast(C.byref(s),C.POINTER(layout.State)),8,ctx['ctrr_callbacks'][-1],None,C.byref(r),C.byref(state))
  if r.status and len(strict)==start[4]:strict.append([r.status,r.stop,r.missing,r.width])
  data=copy.deepcopy(dict(scope='same-main-post-cold-ctrr-layout',result=serial(r),entry_state=serial(s),final_state=serial(state),accesses=rows[start[0]:],translated_accesses=paths[start[1]:],architecture_events=events[start[2]:],errors=errors[start[3]:],strict=strict[start[4]:],calls=calls[start[5]:],overlays=ctx['reader'].state()['overlays'],standard_pauth_keys={n:ctx['domain'].cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},architecture_bank=ctx['ctrr_vendor'].state()))
  if continuation is not None:data['continuation']=continuation(dict(ctx,post_layout_result=r,post_layout_state=state))
  return data
 if copy_source is not None or dt_reference is not None:
  from functools import partial
  from types import SimpleNamespace
  from unittest.mock import patch
  recipient=dt_reference or partial(top.dtmain.reference,copy_source=copy_source)
  with patch.object(top.header,'dtmain',SimpleNamespace(reference=recipient,bind=top.dtmain.bind)):
   return cold.prior.reference(c,stages,out/'main-lineage',vendor_factory=vendor,continuation=run)
 mmu=fixups.mmu;previous=mmu.reference
 def wrapped(lib,cc,tp,pp,**kw):return previous(lib,cc,tp,pp,prepublish=lambda reader,raw:top.publish(reader,c,'independent',out),**kw)
 try:
  mmu.reference=wrapped
  return cold.prior.reference(c,stages,out/'main-lineage',vendor_factory=vendor,continuation=run)
 finally:mmu.reference=previous

def composed(g):
 first=cold.prior.find(g);last=first['continuation'];own=copy.deepcopy(last)
 for k in('accesses','translated_accesses','architecture_events','errors','strict','calls'):own[k]=first[k]+last[k]
 return own

def compare(c,t,g,out):
 first=cold.prior.find(g);own=composed(g);errors=list(own['errors']);diff={}
 for k in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys','architecture_bank'):
  a,z=t[k],own[k]
  if k=='architecture_bank':
   a,z=copy.deepcopy(a),copy.deepcopy(z)
   for bank in(a,z):
    initial=bank['initial_ranges'].pop('handle');assert initial and initial==bank['range_state'].pop('handle')
  if a!=z:
   errors.append(k)
   if isinstance(a,list)and k!='overlays':
    j=next((j for j,(x,y)in enumerate(zip(a,z))if x!=y),min(len(a),len(z)));diff[k]=dict(index=j,counts=[len(a),len(z)],original=a[max(0,j-1):j+3],C=z[max(0,j-1):j+3])
   else:diff[k]='different'
 r=own['result'];s=own['final_state'];f=t['strict_before_frame']if t['status']in(1,2)else t['frame']
 if([x[:4]for x in t['strict']],t['status'],t['stop'])!=([x[:4]for x in own['strict']],r['status'],r['stop']):errors.append('strict/status/stop')
 if len(t['pending'])!=len(own['calls']):errors.append('pending count')
 for a,z in zip(t['pending'],own['calls']):
  if any(a[k]!=z[k]for k in('pc','target','return_pc'))or any(z['defined_argument_mask']>>j&1 and a['arguments'][j]!=z['arguments'][j]for j in range(8)):errors.append('pending arguments')
 def statecheck(s,f,key):
  bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
  if bad or not s['sp_known']or s['sp']!=f['sp']or s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append(key+' '+str(bad))
 statecheck(s,f,'final state');statecheck(first['entry_state'],t['initial_frame'],'actual main entry state')
 seam=dict(first['arm_io_seam'],sp_known=True);statecheck(seam,t['seams'][str(fixups.base(c)+0x74db0)],'actual arm-io/CTRR seam')
 if t['pending']or own['calls']:errors.append('actual layout caller remains pending')
 if r['stage']!=3 or t['stop']!=fixups.base(c)+0x88a78:errors.append('layout entry boundary')
 if first['ctrr']['fields_written']!=12 or first['ctrr']['status']:errors.append('actual cold CTRR products')
 products=cold.prior.descriptors.descriptor_products(c,own['overlays'])
 row=dict(status='FAIL'if errors else'PASS_SOURCE_TOP_MAIN_COLD_CTRR_LAYOUT',errors=errors,new_original_words=t['newly_executed_words'],reused_current_scope_words=t['reused_current_scope_words'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18,19)for e in t['architecture_events']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),stop=hex(t['stop']),strict=t['strict'],post=r['post'],layout=r['layout'],known_mask=hex(s['known_mask']),descriptor_count=products['count'],same_Bus=True,actual_main_caller=True,source_top=hex(c['source_top_constraint']),old_passed_guest_words_executed=0,target_state_imported_into_C=False,native_boot_admission=False)
 save(out/'difference.json',dict(difference=diff,final_state=s,**row));save(out/'descriptor-products.json',products);return row

def producer_checks(c,first,targets,g,out):
 checks=[]
 for name,fn in [('copy',lambda d:top.boot.compare(c,first[0],g,d)),('DT',lambda d:top.dtmain.compare(c,first[1],g,d)),('header',lambda d:top.header.compare(c,first[2],g,set(load(FIRST/'register-definition-proof.json')['final_known_GPRs']),d)),('first-entropy',lambda d:entropy.compare(c,first[3],g,d)),('tail',lambda d:tail.compare(c,targets[0],g,d)),('workspace',lambda d:cold.prior.descriptors.mainws.composed_compare(c,targets[1],g,d)),('descriptors',lambda d:cold.prior.descriptors.compare(c,targets[3],g,d))]:
  dest=out/name;dest.mkdir(exist_ok=True);r=fn(dest);checks.append(dict(scope=name,status=r['status'],errors=r['errors']))
 own=cold.prior.descriptors.find(g)['range'];t=targets[2];s=own['state'];f=t['frame'];errors=[k for k in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys')if t[k]!=own[k]]
 bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
 if bad or(s['sp'],s['pc'])!=(f['sp'],f['pc'])or own['result']['status']or own['result']['stop']!=t['stop']:errors.append('range known state '+str(bad))
 checks.append(dict(scope='range',status='FAIL'if errors else'PASS',errors=errors));save(out/'producer-checks.json',checks);return checks

def main():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--output',type=Path,default=Q/'sptm-main-source-layout');a.add_argument('--reference-name',default='C-v1');a.add_argument('--targets-only',action='store_true');args=a.parse_args();out=args.output;assert out.is_dir(),'G-backed output required'
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='own source top survives unchanged main20-descriptor producers and creates real positive AVAILABLE, then actual post BL88770 enters layout on same cold-source main recipient',expected='all saved scopes pass complete CPU/fetch/read/VA-PA proof; only new coldCTRR/post/layout suffix executes; independent C computes every stage and own source bank',reject='old final overlays replace ambient new top, target RAM/keys into C, ABI register resets, invented descriptors/query globals, native-startup claim',native_boot_admission=False))
 try:
  stages,parent,first,targets=prepare(c,out);tp=out/'target.json.gz'
  if not tp.exists():compressed(tp,original(c,stages,parent,targets[-1],out))
  t=load(tp);print(dict(new_words=t['newly_executed_words'],reused=t['reused_current_scope_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
  if args.targets_only:return
  co=out/args.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
  if not cp.exists():compressed(cp,reference(c,stages,co))
  g=load(cp);checks=producer_checks(c,first,targets,g,co);row=compare(c,t,g,co)
  if load(FIRST/'source-producer-original.json')!=g['prepublication']:row['errors'].append('own source publication')
  produced=g['prepublication']['source_top'];post=row['post'];expected_pages=(c['fields']['phys_base']+c['fields']['mem_size']-produced)>>14
  if post['first_avail']!=produced or post['layout_arguments'][2]!=produced or post['available_pages']!=expected_pages:row['errors'].append('source top to AVAILABLE/layout data dependency')
  row['producer_checks']=checks;row['read_proved_later_words']={label:v['instructions']for label,v in zip(('tail','workspace','range','descriptors','arm_io_ctrr_prefix'),targets)}
  row.update(reused_later_words=sum(v['instructions']for v in targets),reused_predecessor_words=32234+245+1863,next_unexecuted_PC=hex(fixups.base(c)+0x88a78),first_missing_predecessor=None)
  if any(v['errors']for v in checks)or row['errors']:row['status']='FAIL'
  save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True);assert row['status']!='FAIL',row
 except BaseException:
  save(out/'failure.json',dict(status='FAIL',traceback=traceback.format_exc()));raise

if __name__=='__main__':main()
