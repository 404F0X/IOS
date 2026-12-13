"""Stream the actual22-descriptor main reserve/commit continuation."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,itertools,traceback,gc
from pathlib import Path
import sptm_main_source_inventory_check as source
import sptm_layout_reserve_check as reserve
import sptm_layout_commit_check as commit
from vnode_reference_check import U,Bus,Read,Write,Action,Invoke,load,save,compressed

Q=source.Q;fixups=source.fixups;SOURCE=Q/'sptm-main-source-inventory'
GROUPS=('accesses','translated_accesses','architecture_events','errors','strict','calls')

def fixture():
 c=copy.deepcopy(load(SOURCE/'input.json.gz'));c['helper_abi']['ret']=fixups.base(c)+0x89094
 c['helper_ranges'] += [[0x88f14,0x89094],[0x87de4,0x8829c],[0x87100,0x87334]]
 c['tables_continuation']=dict(actual_descriptors=22,expected_reserve_calls=34798,original_calls_per_segment=1024,
  software_DRAM='same own AVAILABLE-derived initial425984B resource; further stores produce only their actual written bytes',
  barriers='first actual DMB/ISB remains strict; no new native or serialized completion policy')
 return c

def compact(t):
 f=copy.deepcopy(t['frame'])
 return dict(status=t['status'],stop=t['stop'],strict=copy.deepcopy(t['strict']),pending=copy.deepcopy(t['pending']),
  frame=f,initial_frame=copy.deepcopy(f),strict_before_frame=copy.deepcopy(f),instructions=0,trace=[],fetches=[],
  accesses=[],translated_accesses=[],architecture_events=[],standard_pauth_keys=t['standard_pauth_keys'],overlays=t['overlays'])

def context(c,out):
 _,stages,_=source.main.tail.read_parent(source.main.OLD/'producer/prefix');cache=out/'own-predecessor.json.gz'
 if not cache.exists():
  t=load(SOURCE/'target.json.gz');assert not t['status']and t['stop']==fixups.base(c)+0x88f14
  compressed(cache,compact(t));save(out/'predecessor.json',dict(status='PASS',source=str(SOURCE/'C-v1/checks.json'),own_original_source=str(SOURCE/'target.json.gz'),reused_passed_scope_words=t['instructions'],guest_words_reexecuted=0,C_uses_saved_state=False))
 state=load(cache);parent=source.top.after(stages[-1],state);return stages,parent,state

def original_segment(c,parent,state,out):
 workspace=source.workspace;live=workspace.live;modules=(workspace,workspace.entry,live);old=[(m,m.inspect)for m in modules];real=inspect
 class ScopedInspect:
  @staticmethod
  def getsource(fn):
   text=real.getsource(fn)
   if fn is fixups.original:
    text=text.replace('for _ in range(200000):','for _ in range(300000):')
    text=text.replace('reused=len(trace)','reused=len(trace);reserve_entries=0')
    text=text.replace('  if pc==boundary:break',"  if pc==base(c)+0x87de4:reserve_entries+=1\n  if reserve_entries>=c['tables_continuation']['original_calls_per_segment'] and pc in(base(c)+0x88f94,base(c)+0x88fd8,base(c)+0x89018):break\n  if pc==boundary:break")
   if fn is live.original:
    text=text.replace("inst.mnemonic=='ldsetl'","inst.mnemonic in('ldsetl','ldaddh')")
    # A CPU API page is only a transport. Writes may map finite physical
    # capacity; every later read still goes through authoritative Reader.
    text=text.replace('   reader.read(a,n)\n   page=a&',"   if kind==uc.UC_MEM_READ_UNMAPPED:reader.read(a,n)\n   else:reader._bounds(a,n)\n   page=a&")
    marker='    ns=dict(vars(fixups));';assert marker in text
    check="""  if op in('dmb','dsb','isb'):
   word=int.from_bytes(w[pc],'little');events.append(dict(kind=11,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);break
  try:u.emu_start(pc,0,count=1)"""
    text=text.replace(marker,"    text=text.replace('  try:u.emu_start(pc,0,count=1)',"+repr(check)+")\n"+marker)
   return text
 try:
  for m,_ in old:m.inspect=ScopedInspect
  return workspace.original(c,parent,out,resume=state)
 finally:
  for m,v in old:m.inspect=v

def originals(c,parent,state,out):
 folder=out/'original';folder.mkdir(exist_ok=True);manifest=out/'original-segments.json';segments=load(manifest)if manifest.exists()else[]
 if segments:state=load(folder/segments[-1]['checkpoint'])
 while not segments or not segments[-1]['terminal']:
  index=len(segments);dest=folder/f'{index:04d}';dest.mkdir(exist_ok=True);tp=dest/'target.json.gz'
  if not tp.exists():compressed(tp,original_segment(c,parent,state,dest))
  t=load(tp);terminal=bool(t['status']or t['stop']==fixups.base(c)+0x89094);cp=dest/'checkpoint.json.gz';state=compact(t);compressed(cp,state)
  row=dict(index=index,target=str(tp.relative_to(folder)),checkpoint=str(cp.relative_to(folder)),words=t['instructions'],accesses=len(t['accesses']),events=len(t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],terminal=terminal)
  segments.append(row);save(manifest,segments);print(dict(original_segment=index,**{k:row[k]for k in('words','accesses','stop','strict')}),flush=True)
  del t;gc.collect()
 compressed(out/'target.json.gz',state);return segments,state

def reference(c,stages,out):
 rlib=reserve.build(out/'reserve');clib=commit.build(out/'commit');serial=fixups.main.image.vr.pl.serial
 folder=out/'stream';folder.mkdir(exist_ok=True)
 def run(ctx):
  B=fixups.base(c);p=ctx['inventory_result'];state=ctx['inventory_state'];assert not p.status and p.stop==B+0x88f14
  names=('workspace_accesses','workspace_translated','workspace_events','workspace_errors','workspace_strict','workspace_calls');groups=[ctx[k]for k in names];starts=[len(v)for v in groups]
  buffer={k:[]for k in GROUPS};chunks=[];totals={k:0 for k in GROUPS};domain=ctx['domain'];paclen=len(domain.pac_events);fetchlen=len(domain.pac_fetches)
  def flush():
   if not any(buffer.values()):return
   name=f'{len(chunks):04d}.json.gz';compressed(folder/name,buffer);counts={k:len(v)for k,v in buffer.items()}
   for k in GROUPS:totals[k]+=counts[k];buffer[k].clear()
   chunks.append(dict(file=name,counts=counts));save(out/'stream.json',dict(chunks=chunks,totals=totals,complete=False));print(dict(C_stream=len(chunks),accesses=totals['accesses']),flush=True)
  def drain():
   for k,group,start in zip(GROUPS,groups,starts):buffer[k].extend(group[start:]);del group[start:]
   del domain.pac_events[paclen:];del domain.pac_fetches[fetchlen:]
   if len(buffer['accesses'])>=16384:flush()
  parent_read,parent_write,parent_action,parent_invoke=ctx['ctrr_callbacks']
  @Read
  def read(o,pc,a,n,v):
   ok=parent_read(o,pc,a,n,v);drain();return ok
  @Write
  def write(o,pc,a,n,v):
   ok=parent_write(o,pc,a,n,v);drain();return ok
  @Action
  def action(o,kind,pc,operand,v):
   if kind==11 and pc in(B+0x88208,B+0x8820c):
    buffer['architecture_events'].append(dict(kind=11,pc=pc,operand=operand,known=False));buffer['strict'].append([3,pc,operand,0]);return 0
   ok=parent_action(o,kind,pc,operand,v);drain();return ok
  @Invoke
  def invoke(o,p,r):
   ok=parent_invoke(o,p,r);drain();return ok
  bus=Bus(None,read,read,write,action);rr=reserve.Result();rs=reserve.State()
  rlib.vm_sptm_boot_layout_reserve_state_at_reference(C.byref(bus),B,B+0x88f14,C.byref(state),8,invoke,None,C.byref(rr),C.byref(rs));reserve_result=serial(rr);r=rr;s=rs;cr=None
  if not rr.status:
   assert rr.stop==B+0x89028
   cr=commit.Result();cs=commit.State();clib.vm_sptm_boot_layout_commit_state_at_reference(C.byref(bus),B,B+0x89028,C.byref(rs),8,invoke,None,C.byref(cr),C.byref(cs));r=cr;s=cs
  drain()
  if r.status and not totals['strict']and not buffer['strict']:buffer['strict'].append([r.status,r.stop,r.missing,r.width])
  flush();save(out/'stream.json',dict(chunks=chunks,totals=totals,complete=True))
  return dict(scope='same-main-source-tables',result=serial(r),final_state=serial(s),reserve=reserve_result,commit=serial(cr)if cr is not None else None,
   stream=dict(chunks=chunks,totals=totals,folder='stream'),overlays=ctx['reader'].state()['overlays'],
   standard_pauth_keys={n:domain.cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},C_imports_target_state=False,producer_arrays_retained_at_their_original_lengths=all(len(v)==j for v,j in zip(groups,starts)))
 return source.reference(c,stages,out/'ancestors',continuation=run)

def find(g):
 while g.get('scope')!='same-main-source-tables':g=g['continuation']
 return g

def rows(files,key):
 for path in files:
  t=load(path)
  for row in t[key]:yield row

def compare(c,segments,t,g,out):
 own=find(g);original_files=[out.parent/'original'/v['target']for v in segments]
 C_files=[out/'stream'/v['file']for v in own['stream']['chunks']];errors=[];diff={}
 for key in('accesses','translated_accesses','architecture_events'):
  sentinel=object();count=0
  for j,(a,z)in enumerate(itertools.zip_longest(rows(original_files,key),rows(C_files,key),fillvalue=sentinel)):
   if a!=z:errors.append(key);diff[key]=dict(index=j,original='EOF'if a is sentinel else a,C='EOF'if z is sentinel else z);break
   count+=1
  save(out/(key+'-stream-check.json'),dict(status='FAIL'if key in errors else'PASS',compared_rows=count,difference=diff.get(key)))
 for key in('errors','strict','calls'):
  values=list(rows(C_files,key))
  if key=='errors'and values:errors.append(key);diff[key]=values
  if key=='strict'and[v[:4]for v in values]!=[v[:4]for v in t['strict']]:errors.append('strict');diff[key]=values
  if key=='calls'and len(values)!=len(t['pending']):errors.append('calls');diff[key]=values
  if key=='calls':
   for a,z in zip(t['pending'],values):
    if any(a[k]!=z[k]for k in('pc','target','return_pc'))or any(z['defined_argument_mask']>>j&1 and a['arguments'][j]!=z['arguments'][j]for j in range(8)):errors.append('pending arguments')
 r=own['result'];s=own['final_state'];f=t['frame']
 if(t['status'],t['stop'])!=(r['status'],r['stop']):errors.append('status/stop')
 if(t['overlays'],t['standard_pauth_keys'])!=(own['overlays'],own['standard_pauth_keys']):errors.append('all RAM/own keys')
 bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
 if bad:errors.append('known GPR '+str(bad))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if not own['producer_arrays_retained_at_their_original_lengths']:errors.append('upstream producer journal lengths')
 prefix=out/'inventory-prefix';prefix.mkdir(exist_ok=True);save(out/'software-DRAM-original.json',load(SOURCE/'software-DRAM-original.json'))
 predecessor=source.compare(c,load(SOURCE/'target.json.gz'),g,prefix)
 if predecessor['errors']:errors.append('same-main inventory predecessor')
 row=dict(status='FAIL'if errors else'PASS_SAME_MAIN_SOURCE_TABLES',errors=errors,new_original_words=sum(v['words']for v in segments),original_segments=len(segments),C_stream_segments=len(C_files),counts=own['stream']['totals'],stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),reserve=own['reserve'],commit=own['commit'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),same_main=True,same_Bus=True,actual_descriptors=22,expected_total_reserve_calls=34798,old_passed_guest_words_executed=0,C_imports_target_state=False,native_boot_admission=False)
 row['inventory_predecessor_check']=dict(status=predecessor['status'],errors=predecessor['errors'])
 row['unexecuted_after_boundary']='actual DMB/ISB completion and remaining descriptor commit continuation'if t['stop']==fixups.base(c)+0x88208 else'continuation after the recorded strict boundary'
 save(out/'difference.json',dict(**row,difference=diff,final_state=s,original_frame=f));return row

def main():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--output',type=Path,default=Q/'sptm-main-source-tables');a.add_argument('--reference-name',default='C-v1');a.add_argument('--targets-only',action='store_true');a.add_argument('--reference-only',action='store_true');args=a.parse_args();out=args.output;assert out.is_dir(),'G-backed output required';c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual22-descriptor main inventory produces its complete table reserve and first real commit dependency',expected='bounded original1024-call checkpoints and streaming C journals retain all partial writes and agree at the true strict boundary',reject='small functionABI descriptors or tables imported, old guest rerun, silent barrier/vendor/PAC success, original target state into C',native_boot_admission=False))
 try:
  stages,parent,state=context(c,out)
  if not args.reference_only:segments,t=originals(c,parent,state,out)
  if args.targets_only:return
  co=out/args.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
  if not cp.exists():compressed(cp,reference(c,stages,co))
  if args.reference_only:return
  row=compare(c,segments,t,load(cp),co);save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
 except BaseException:save(out/'failure.json',dict(status='FAIL',traceback=traceback.format_exc()));raise

if __name__=='__main__':main()
