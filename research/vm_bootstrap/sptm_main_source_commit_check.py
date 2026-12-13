"""Actual same-main22-descriptor commit in explicit single-PE software RAM."""
from __future__ import annotations
import argparse,copy,ctypes as C,gc,inspect,itertools,traceback
from pathlib import Path
import sptm_main_source_tables_check as prior
from sptm_boot_barriers import PROFILE,SerialDomain
from vnode_reference_check import Bus,Read,Write,Action,Invoke,load,save,compressed

Q=prior.Q;source=prior.source;fixups=prior.fixups;SOURCE=Q/'sptm-main-source-tables';GROUPS=prior.GROUPS

def fixture():
 c=copy.deepcopy(load(SOURCE/'input.json.gz'))
 c.update(leaf_commit_barrier_domain=copy.deepcopy(PROFILE),barrier_image_base=fixups.base(c),native_boot_admission=False)
 c['commit_continuation']=dict(entry=fixups.base(c)+0x88208,stop=fixups.base(c)+0x89094,original_leaf_stores_per_segment=1024,
  original_prefix='saved own strict-before first DMB; complete old journals readproof only',C_prefix='all raw producers and actual34798 reserves recomputed')
 return c

def public_counts(c,accesses):
 public=(r for r in accesses if not any(lo<=r[2]<hi for lo,hi in c.get('private_ranges',[])))
 beats=writes=0
 for r in public:
  n=(r[3]+7)//8;beats+=n
  if r[0]=='w':writes+=n
 return beats,writes

def advanced(c,state,t):
 a,w=public_counts(c,t['accesses']);result=dict(state,public_accesses=state['public_accesses']+a,public_writes=state['public_writes']+w)
 events=[v for v in t['architecture_events']if v['kind']==11 and v.get('known')]
 if events:result.update(order_epoch=events[-1]['order_epoch'],fetch_epoch=events[-1]['fetch_epoch'])
 return result

def prefix_files():
 return[SOURCE/'original'/r['target']for r in load(SOURCE/'original-segments.json')]

def context(c,out):
 _,stages,_=source.main.tail.read_parent(source.main.OLD/'producer/prefix');cache=out/'own-predecessor.json.gz';counter=out/'original-prefix-counters.json'
 if not cache.exists():
  t=load(SOURCE/'target.json.gz');assert(t['status'],t['stop'],t['strict'])==(3,fixups.base(c)+0x88208,[[3,fixups.base(c)+0x88208,0xd5033bbf,0]])
  compressed(cache,prior.compact(t));save(out/'predecessor.json',dict(status='PASS',source=str(SOURCE/'C-v1/checks.json'),own_original_source=str(SOURCE/'target.json.gz'),reused_passed_scope_words=sum(v['words']for v in load(SOURCE/'original-segments.json')),old_guest_words_reexecuted=0,C_uses_saved_state=False))
 if not counter.exists():
  state=dict(public_accesses=0,public_writes=0,order_epoch=0,fetch_epoch=0)
  for p in prefix_files():state=advanced(c,state,load(p))
  save(counter,state)
 t=load(cache);return stages,source.top.after(stages[-1],t),t,load(counter)

def original_segment(c,parent,t,out,counters):
 workspace=source.workspace;live=workspace.live;modules=(workspace,workspace.entry,live);old=[(m,m.inspect)for m in modules];real=inspect
 class ScopedInspect:
  @staticmethod
  def getsource(fn):
   text=real.getsource(fn)
   if fn is fixups.original:
    text=text.replace('for _ in range(200000):','for _ in range(300000):')
    text=text.replace('reused=len(trace)','reused=len(trace);leaf_stores=0')
    text=text.replace('  if pc==boundary:break',"  if pc==base(c)+0x881dc:leaf_stores+=1\n  if leaf_stores>=c['commit_continuation']['original_leaf_stores_per_segment'] and pc==base(c)+0x881f0:break\n  if pc==boundary:break")
   if fn is live.original:
    text=text.replace("inst.mnemonic=='ldsetl'","inst.mnemonic in('ldsetl','ldaddh')")
    text=text.replace('   reader.read(a,n)\n   page=a&',"   if kind==uc.UC_MEM_READ_UNMAPPED:reader.read(a,n)\n   else:reader._bounds(a,n)\n   page=a&")
    marker='    ns=dict(vars(fixups));';assert marker in text
    check="""  if op in('dmb','dsb','isb'):
   word=int.from_bytes(w[pc],'little');barrier_event=barriers.event(pc,word,accesses);events.append(barrier_event)
   if not barrier_event['known']:strict.append([3,pc,word,0]);break
  try:u.emu_start(pc,0,count=1)"""
    initial=" initial=copy.deepcopy(resume['initial_frame'])if resume else frame();boundary="
    text=text.replace(marker,"    text=text.replace('  try:u.emu_start(pc,0,count=1)',"+repr(check)+")\n    text=text.replace("+repr(initial)+","+repr(' from sptm_boot_barriers import SerialDomain\n barriers=SerialDomain(c)\n'+initial)+")\n"+marker)
   return text
 try:
  for m,_ in old:m.inspect=ScopedInspect
  cc=copy.deepcopy(c);cc['serial_barrier_state']=copy.deepcopy(counters)
  return workspace.original(cc,parent,out,resume=t)
 finally:
  for m,v in old:m.inspect=v

def originals(c,parent,state,counters,out):
 folder=out/'original';folder.mkdir(exist_ok=True);manifest=out/'original-segments.json';segments=load(manifest)if manifest.exists()else[]
 if segments:
  last=segments[-1];state=load(folder/last['checkpoint']);counters=last['serial_barrier_state']
 while not segments or not segments[-1]['terminal']:
  index=len(segments);dest=folder/f'{index:04d}';dest.mkdir(exist_ok=True);tp=dest/'target.json.gz'
  if not tp.exists():compressed(tp,original_segment(c,parent,state,dest,counters))
  t=load(tp);terminal=bool(t['status']or t['stop']==fixups.base(c)+0x89094);counters=advanced(c,counters,t)
  cp=dest/'checkpoint.json.gz';state=prior.compact(t);compressed(cp,state)
  row=dict(index=index,target=str(tp.relative_to(folder)),checkpoint=str(cp.relative_to(folder)),words=t['instructions'],accesses=len(t['accesses']),events=len(t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],terminal=terminal,serial_barrier_state=counters)
  segments.append(row);save(manifest,segments);print(dict(original_segment=index,**{k:row[k]for k in('words','accesses','stop','strict')}),flush=True);del t;gc.collect()
 compressed(out/'target.json.gz',state);return segments,state

def reference(c,stages,out):
 rlib=prior.reserve.build(out/'reserve');clib=prior.commit.build(out/'commit');serial=fixups.main.image.vr.pl.serial
 folder=out/'stream';folder.mkdir(exist_ok=True)
 def run(ctx):
  B=fixups.base(c);p=ctx['inventory_result'];state=ctx['inventory_state'];assert not p.status and p.stop==B+0x88f14
  groups=[ctx[k]for k in('workspace_accesses','workspace_translated','workspace_events','workspace_errors','workspace_strict','workspace_calls')];starts=[len(v)for v in groups]
  buffer={k:[]for k in GROUPS};chunks=[];totals={k:0 for k in GROUPS};domain=ctx['domain'];paclen=len(domain.pac_events);fetchlen=len(domain.pac_fetches);barriers=SerialDomain(c);first=None
  def flush():
   if not any(buffer.values()):return
   a,w=public_counts(c,buffer['accesses']);barriers.prior_accesses+=a;barriers.prior_writes+=w
   name=f'{len(chunks):04d}.json.gz';compressed(folder/name,buffer);counts={k:len(v)for k,v in buffer.items()}
   for k in GROUPS:totals[k]+=counts[k];buffer[k].clear()
   chunks.append(dict(file=name,counts=counts));save(out/'stream.json',dict(chunks=chunks,totals=totals,complete=False));print(dict(C_stream=len(chunks),accesses=totals['accesses']),flush=True)
  def drain():
   for k,g,j in zip(GROUPS,groups,starts):buffer[k].extend(g[j:]);del g[j:]
   del domain.pac_events[paclen:];del domain.pac_fetches[fetchlen:]
   if len(buffer['accesses'])>=16384:flush()
  pr,pw,pa,pi=ctx['ctrr_callbacks']
  @Read
  def read(o,pc,a,n,v):
   ok=pr(o,pc,a,n,v);drain();return ok
  @Write
  def write(o,pc,a,n,v):
   ok=pw(o,pc,a,n,v);drain();return ok
  @Action
  def action(o,kind,pc,operand,v):
   nonlocal first
   if kind==11 and pc in(B+0x88208,B+0x8820c):
    if first is None:
     first=dict(counts={k:totals[k]+len(buffer[k])for k in GROUPS},overlays=ctx['reader'].state()['overlays'],standard_pauth_keys={n:domain.cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()})
    event=barriers.event(pc,operand,buffer['accesses']);buffer['architecture_events'].append(event)
    if not event['known']:buffer['strict'].append([3,pc,operand,0]);return 0
    v[0]=0;return 1
   ok=pa(o,kind,pc,operand,v);drain();return ok
  @Invoke
  def invoke(o,p,r):
   ok=pi(o,p,r);drain();return ok
  bus=Bus(None,read,read,write,action);rr=prior.reserve.Result();rs=prior.reserve.State()
  rlib.vm_sptm_boot_layout_reserve_state_at_reference(C.byref(bus),B,B+0x88f14,C.byref(state),8,invoke,None,C.byref(rr),C.byref(rs));reserve_result=serial(rr);r=rr;s=rs;cr=None
  if not rr.status:
   assert rr.stop==B+0x89028
   cr=prior.commit.Result();cs=prior.commit.State();clib.vm_sptm_boot_layout_commit_state_at_reference(C.byref(bus),B,B+0x89028,C.byref(rs),8,invoke,None,C.byref(cr),C.byref(cs));r=cr;s=cs
  drain()
  if r.status and not totals['strict']and not buffer['strict']:buffer['strict'].append([r.status,r.stop,r.missing,r.width])
  flush();save(out/'stream.json',dict(chunks=chunks,totals=totals,complete=True))
  return dict(scope='same-main-source-commit',result=serial(r),final_state=serial(s),reserve=reserve_result,commit=serial(cr)if cr is not None else None,
   stream=dict(chunks=chunks,totals=totals,folder='stream'),first_DMB_predecessor=first,barrier_completion=dict(order_epoch=barriers.order_epoch,fetch_epoch=barriers.fetch_epoch,public_accesses=barriers.prior_accesses,public_writes=barriers.prior_writes),overlays=ctx['reader'].state()['overlays'],
   standard_pauth_keys={n:domain.cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},C_imports_target_state=False,producer_arrays_retained_at_their_original_lengths=all(len(g)==j for g,j in zip(groups,starts)))
 return source.reference(c,stages,out/'ancestors',continuation=run)

def find(g):
 while g.get('scope')!='same-main-source-commit':g=g['continuation']
 return g

def original_rows(files,key):
 # The first running oracle used the generic PAuth logger's scratch `event`
 # for a software barrier, which appended that same event twice and added
 # an unrelated register value. Preserve all raw journals; repair only this
 # exact adjacent, byte-identical logging pair during offline comparison.
 it=iter(prior.rows(files,key))
 for row in it:
  if key=='architecture_events'and row['kind']==11 and row.get('known')and'value'in row:
   duplicate=next(it);assert duplicate==row,'unexpected barrier logger pair'
   row=copy.deepcopy(row);del row['value']
  yield row

def compare(c,segments,t,g,out):
 own=find(g);old=load(SOURCE/'C-v1/checks.json');original_files=[out.parent/'original'/r['target']for r in segments];C_files=[out/'stream'/r['file']for r in own['stream']['chunks']];errors=[];diff={};logger_correction=None
 for key in('accesses','translated_accesses','architecture_events'):
  n=old['counts'][key]-(key=='architecture_events');before=itertools.islice(prior.rows(prefix_files(),key),n)
  expected=itertools.chain(before,original_rows(original_files,key));sentinel=object();count=0
  for j,(a,z)in enumerate(itertools.zip_longest(expected,prior.rows(C_files,key),fillvalue=sentinel)):
   if a!=z:errors.append(key);diff[key]=dict(index=j,original='EOF'if a is sentinel else a,C='EOF'if z is sentinel else z);break
   count+=1
  save(out/(key+'-stream-check.json'),dict(status='FAIL'if key in errors else'PASS',compared_rows=count,readproof_prefix_rows=n,new_rows=count-n,difference=diff.get(key)))
  if key=='architecture_events'and key not in errors:
   logger_correction=dict(removed_duplicate_barrier_rows=sum(v['events']for v in segments)-(count-n),raw_journals_preserved=True,guest_words_reexecuted=0,policy='only exact adjacent identical known-barrier pairs with the extraneous PAuth scratch value field')
 for key in('errors','strict','calls'):
  values=list(prior.rows(C_files,key))
  if key=='errors'and values:errors.append(key);diff[key]=values
  if key=='strict'and[v[:4]for v in values]!=[v[:4]for v in t['strict']]:errors.append('strict');diff[key]=values
  if key=='calls'and values!=t['pending']:errors.append('calls');diff[key]=values
 prior_state=load(SOURCE/'target.json.gz');first=own['first_DMB_predecessor']
 if first is None or any(first[k]!=prior_state[k]for k in('overlays','standard_pauth_keys')):errors.append('full first-DMB predecessor RAM/keys')
 if first is not None and any(first['counts'][k]!=old['counts'][k]-(k=='architecture_events')for k in('accesses','translated_accesses','architecture_events')):errors.append('first-DMB prefix journal lengths')
 r=own['result'];s=own['final_state'];f=t['frame']
 if(t['status'],t['stop'])!=(r['status'],r['stop']):errors.append('status/stop')
 if(t['overlays'],t['standard_pauth_keys'])!=(own['overlays'],own['standard_pauth_keys']):errors.append('all RAM/own keys')
 bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
 if bad:errors.append('known GPR '+str(bad))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if not own['producer_arrays_retained_at_their_original_lengths']:errors.append('upstream journal lengths')
 prefix=out/'inventory-prefix';prefix.mkdir(exist_ok=True);save(out/'software-DRAM-original.json',load(prior.SOURCE/'software-DRAM-original.json'));predecessor=source.compare(c,load(prior.SOURCE/'target.json.gz'),g,prefix)
 if predecessor['errors']:errors.append('same-main inventory predecessor')
 if not r['status']:
  if r['stop']!=fixups.base(c)+0x89094 or r['returned']:errors.append('real89094 boundary')
  if r['processed']!=22:errors.append('all22 descriptors processed')
  if own['barrier_completion']['order_epoch']!=r['commit_calls']or own['barrier_completion']['fetch_epoch']!=r['commit_calls']:errors.append('all commit barrier epochs')
 row=dict(status='FAIL'if errors else('PASS_SAME_MAIN_SOURCE_COMMIT'if not r['status']else'PASS_SAME_MAIN_SOURCE_COMMIT_STRICT'),errors=errors,new_original_words=sum(v['words']for v in segments),original_segments=len(segments),C_stream_segments=len(C_files),counts=own['stream']['totals'],stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),reserve=own['reserve'],commit=own['commit'],barrier_completion=own['barrier_completion'],software_barrier_domain=PROFILE,mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),same_main=True,same_Bus=True,actual_descriptors=22,old_passed_guest_words_executed=0,C_imports_target_state=False,native_boot_admission=False,inventory_predecessor_check=dict(status=predecessor['status'],errors=predecessor['errors']))
 row['original_event_logger_correction']=logger_correction
 save(out/'difference.json',dict(**row,difference=diff,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-source-commit');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output required';c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual same-main22 descriptor recipient completes commit in existing explicit single-PE synchronous Normal RAM domain',expected='saved first-DMB own state advances to89094 or first strict missing dependency; allraw C and complete prefix+continuation readproof agree',reject='passed guest reexecution, target RAM/keys into C, finished tables supplied, unknown barriers or native completion admitted',software_barrier_domain=PROFILE))
 try:
  stages,parent,state,counters=context(c,out)
  if not a.reference_only:segments,t=originals(c,parent,state,counters,out)
  if a.targets_only:return
  co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
  if not cp.exists():compressed(cp,reference(c,stages,co))
  if a.reference_only:return
  row=compare(c,segments,t,load(cp),co);save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
 except BaseException:save(out/'failure.json',dict(status='FAIL',traceback=traceback.format_exc()));raise

if __name__=='__main__':main()
