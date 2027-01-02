"""Actual source-slot physical entry -> natural X1 -> main copy -> DT return."""
from __future__ import annotations
import argparse,copy,inspect
from pathlib import Path
import sptm_entry_source_slot_check as entry
import sptm_main_source_slot_check as slot
from vnode_reference_check import load,save,compressed

Q=entry.Q;top=entry.top;boot=top.boot;dt=top.dtmain;fixups=entry.fixups
FIRST=Q/'sptm-entry-source-slot'

def fixture():
 c=copy.deepcopy(load(FIRST/'input.json.gz'))
 c.update(entry_slot_copy_connection='actual own physical X0/X20/X21 through MMU/full438; natural main X1, tree-only analysis publication before copy',actual_same_main=True)
 return c

def predecessor(c,out):
 """Reuse unchanged physical originals; only later tree publication is new."""
 old=load(FIRST/'input.json.gz');assert all(c[k]==v for k,v in old.items())
 stages=[load(FIRST/name/(old['name']+'-target.json.gz'))for name in('tables','control','pauth','mmu')]
 t=load(FIRST/'fixups-target.json.gz');assert not t['status']and t['stop']==fixups.base(c)+0x73670
 parent=top.after(stages[-1],t)
 # This metadata is used only by the original runner to restore the actual
 # backend controls from its own physical predecessor; no GPR is replaced.
 parent['entry_backend_frame']=stages[2]['frame']
 source=stages[0]['prepublication'];assert parent['frame']['x'][1]==source['entry_X0']+c['fields']['virt_base']-c['fields']['phys_base']
 save(out/'predecessor.json',dict(status='PASS',source=str(FIRST/'C-v1/checks.json'),unchanged_original_words=32234,guest_words_reexecuted=0,publication_timing='after full438 snapshot, before actual73670',frame_GPRs_overridden=[]))
 return stages,parent,source

def publish_tree(ctx,c,actor,out):
 reader=ctx['reader'];producer=ctx['prepublication']['producer']
 write=ctx['domain'].write_physical if actor=='independent'else reader.write
 receipt=slot.publish_tree(reader,write,c,actor,out,producer)
 receipt.update(physical_entry_connected=True,actual_same_main=True)
 return receipt

def targets(c,out):
 stages,parent,source=predecessor(c,out)
 reader=dt.LoaderBacking(c['plan'])
 try:
  for row in parent['overlays']:reader.write(row['address'],bytes.fromhex(row['data']))
  receipt=publish_tree(dict(reader=reader,prepublication=source),c,'original',out)
  parent['overlays']=reader.state()['overlays']
 finally:reader.close()
 save(out/'analysis-tree-original.json',receipt)
 real_inspect=inspect
 class OwnInspect:
  @staticmethod
  def getsource(fn):
   text=real_inspect.getsource(fn)
   if fn is fixups.original:
    marker="pp=load(Q/'sptm-entry-pauth/cold-source-ready-target.json.gz')['frame']"
    assert marker in text;text=text.replace(marker,"pp=parent['entry_backend_frame']")
   return text
 previous=boot.inspect,dt.inspect
 try:
  boot.inspect=OwnInspect;dt.inspect=OwnInspect
  path=out/'copy-target.json.gz'
  if not path.exists():compressed(path,boot.original(c,parent,out))
  ct=load(path);assert ct['stop']==fixups.base(c)+0x72924
  path=out/'DT-target.json.gz'
  if not path.exists():compressed(path,dt.original(c,top.after(parent,ct),out))
  it=load(path)
 finally:boot.inspect,dt.inspect=previous
 assert ct['initial_frame']['x']==parent['frame']['x']
 assert ct['initial_frame']['x'][1]==receipt['copy_va']
 assert not it['status']and it['stop']==fixups.base(c)+0x73698,it['strict']
 return stages,ct,it,receipt

def reference(c,stages,out,*,continuation=None):
 """Live physical-entry -> copy -> DT; optional callback at real73698.

 Existing boot.copy_source only asserts naturally produced X1 for the
 physical_entry_connected receipt. It does not replace that register.
 """
 def copy_source(ctx):return publish_tree(ctx,c,'independent',out)
 previous=boot.reference
 text=inspect.getsource(previous)
 marker="return fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run,domain_type=domain_type)"
 assert marker in text
 text=text.replace(marker,"return entry_reference(c,stages,out/'physical-entry',continuation=run)")
 ns=dict(vars(boot),entry_reference=entry.reference);exec(compile(text,__file__+':physical-entry-copy-C','exec'),ns)
 try:
  boot.reference=ns['reference']
  return dt.reference(c,stages,out,continuation=continuation,copy_source=copy_source)
 finally:boot.reference=previous

def compare(c,stages,ct,it,receipt,g,out):
 checks=[]
 for label,fn,target in [('copy',boot.compare,ct),('DT',dt.compare,it)]:
  folder=out/label;folder.mkdir(exist_ok=True);checks.append(fn(c,target,g,folder))
 own=g['continuation']['continuation'];errors=[e for row in checks for e in row['errors']]
 if own['copy_source']!=receipt:errors.append('analysis tree receipt')
 produced=g['prepublication']['entry_X0'];va=produced+c['fields']['virt_base']-c['fields']['phys_base']
 if ct['initial_frame']['x'][1]!=va or own['result']['source']!=va:errors.append('natural source X1')
 if not receipt['physical_entry_connected']:errors.append('physical pointer continuity')
 for n in(20,21):
  if ct['initial_frame']['x'][n]!=stages[-1]['frame']['x'][n]:errors.append('physical callee-saved X'+str(n))
 row=dict(status='FAIL'if errors else'PASS_PHYSICAL_SOURCE_SLOT_COPY_DT',errors=errors,
  new_original_words=ct['instructions']+it['instructions'],copy_words=ct['instructions'],DT_words=it['instructions'],
  reused_physical_original_words=32234,old_guest_scopes_reexecuted=0,entry_X0=hex(produced),copy_X1=hex(va),
  X20=hex(ct['initial_frame']['x'][20]),X21=hex(ct['initial_frame']['x'][21]),
  actual_same_main=True,physical_entry_connected=True,register_overrides=[],
  source_bytes=receipt['source_bytes'],software_trailer_bytes=receipt['software_trailer_bytes'],analysis_ADT_bytes=receipt['adt_bytes'],
  BootArgs_pair=receipt['raw_map_controls']['BootArgs'],phase=checks[1]['phase'],final_stop=checks[1]['helper_return'],
  ordered_accesses=sum(row.get('ordered_accesses',row.get('all_ordered_accesses',0))for row in checks),
  all_mutable_physical_bytes=checks[1]['applicable_mutable_physical_bytes'],native_boot_admission=False)
 save(out/'checks.json',row);return row

def main():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--output',type=Path,default=Q/'sptm-entry-slot-copy');a.add_argument('--reference-name',default='C-v1');a.add_argument('--targets-only',action='store_true');args=a.parse_args()
 out=args.output.resolve();assert out.is_dir(),'G-backed output required'
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='own physical entry pointer survives naturally through main copy and real DT initialization',expected='736 source bytes plus explicit424 tail already present; tree-only raw analysis publication binds BootArgs pair to own source address; copy and DT return to73698 with phase3',reject='X1/GPR override, original BootArgs republished, target state into C, skipped actual72924 consumer or old guest scope rerun',native_boot_admission=False))
 stages,ct,it,receipt=targets(c,out);print(dict(copy_words=ct['instructions'],DT_words=it['instructions'],stop=hex(it['stop'])),flush=True)
 if args.targets_only:return
 co=out/args.reference_name;co.mkdir(exist_ok=True);path=co/'reference.json.gz'
 if not path.exists():compressed(path,reference(c,stages,co))
 row=compare(c,stages,ct,it,receipt,load(path),co);print(row,flush=True);assert not row['errors'],row['errors']

if __name__=='__main__':main()
