"""Own source r2 slot -> physical X0 -> real cold entry/MMU/full438.

The source's 736 bytes remain intact. 424 additional bytes are declared raw
software input. Vendor semantics remain the existing explicit software domain.
"""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect
from pathlib import Path
import sptm_main_source_top_check as top
import sptm_entry_source_control_check as source_control
from vnode_reference_check import load,save,compressed

fixups=top.fixups;mmu=fixups.mmu;pauth=mmu.prior;control=mmu.control;tables=mmu.tables
loader=top.loader;Q=top.Q

def fixture():
 c=top.fixture();legacy=c.pop('bootargs_address')
 c.update(name='own-source-r2-physical-slot',legacy_software_entry_slot=legacy,
  entry_slot_origin='each implementation own handoff.produce BootArgs_address; no caller address override',
  source_slot_connection='physical68388 X0 -> entry X20/X21 -> MMU high X0 -> main prologue X1',
  software_copy_tail_origin='existing complete_source_input.trailer, explicit424 raw bytes after source-published r2 extent',
  native_boot_admission=False)
 assert len(bytes.fromhex(c['complete_source_input']['trailer']))==424
 return c

def publish(reader,c,which):
 """Publish own source, then explicit raw tail; derive this runner's entry X0.

 Mutates only the supplied private case's bootargs_address. No target output
 or address constraint is accepted. The source writer's bytes are not replaced.
 """
 p=loader.handoff.produce(c['producer_raw'],reader.read,reader.write,loader.source_services(c,which))
 assert p['status']=='PUBLISHED'and p['BootArgs_retired_length']==736
 address=p['BootArgs_address'];raw=reader.read(address,736)
 assert int.from_bytes(raw[:8],'little')==2 and raw[:32].hex()==c['partial_bootargs'][:64]
 tail=bytes.fromhex(c['complete_source_input']['trailer']);assert 736+len(tail)==0x488
 assert 0x488<=p['BootArgs_reservation']
 reader.write(address+736,tail)
 assert reader.read(address,736)==raw
 c['bootargs_address']=address
 return dict(producer=p,entry_X0=address,source_published_bytes=736,
  software_tail=dict(address=address+736,length=len(tail),data=tail.hex(),origin=c['software_copy_tail_origin']),
  source_bytes_preserved=True,physical_entry_pointer_from_own_producer=True,native_boot_admission=False)

def original_entry(c,out):
 """The existing physical runner starts from a fresh CPU, using own source X0."""
 c=copy.deepcopy(c);publication={}
 def install(reader,cc):
  publication.update(publish(reader,cc,'original'))
  return reader.read(cc['bootargs_address'],0x488)
 text=inspect.getsource(tables.original)
 marker="args=bytes.fromhex(c['partial_bootargs']);reader.write(c['bootargs_address'],args)"
 assert marker in text;text=text.replace(marker,'args=install(reader,c)')
 ns=dict(vars(tables),install=install);exec(compile(text,__file__+':physical-source-slot','exec'),ns)
 t=ns['original'](c,out);t['prepublication']=publication
 compressed(out/(c['name']+'-target.json.gz'),t)
 return t

def originals(c,out):
 """Execute changed-input scopes once, each from its own real predecessor."""
 stages=[];cc=copy.deepcopy(c)
 for name in('tables','control','pauth','mmu'):
  folder=out/name;folder.mkdir(exist_ok=True);path=folder/(c['name']+'-target.json.gz')
  if path.exists():t=load(path)
  elif name=='tables':t=original_entry(cc,folder)
  elif name=='control':
   previous=control.Domain
   try:control.Domain=source_control.SourceDomain;t=control.original(cc,stages[0],folder)
   finally:control.Domain=previous
  elif name=='pauth':t=pauth.original(cc,stages[1],stages[0],folder)
  else:t=mmu.original(cc,stages[2],stages[1],stages[0],folder)
  stages.append(t)
  if name=='tables':cc['bootargs_address']=t['prepublication']['entry_X0']
  assert not t['status'],(name,t.get('strict'))
  print(dict(original_scope=name,words=t.get('new_original_words',t.get('executed_original_words')),stop=hex(t['frame']['pc'])),flush=True)
 path=out/'fixups-target.json.gz'
 if path.exists():t=load(path)
 else:
  # The old runner's only fixed predecessor read supplied backend controls.
  # Use these controls from this run's newly produced PAuth predecessor.
  text=inspect.getsource(fixups.original)
  marker="pp=load(Q/'sptm-entry-pauth/cold-source-ready-target.json.gz')['frame']"
  assert marker in text;text=text.replace(marker,"pp=own_pauth['frame']")
  ns=dict(vars(fixups),own_pauth=stages[2]);exec(compile(text,__file__+':own-physical-full438','exec'),ns)
  t=ns['original'](cc,stages[3],out)
  t['original_parent']=str(out/'mmu'/(c['name']+'-target.json.gz'))
  compressed(path,t)
 assert not t['status']and t['stop']==fixups.base(c)+0x73670,t['strict']
 print(dict(original_scope='full438',words=t['instructions'],stop=hex(t['stop'])),flush=True)
 return stages,t

def reference(c,stages,out,*,continuation=None):
 """Reusable live C API: own source -> physical entry -> MMU -> full438.

 continuation receives the unmodified fixups live context (reader/domain/
 main_result/main_bus/callbacks), plus ctx.prepublication with own source and
 software-tail provenance. All saved targets are comparison/readproof only.
 """
 mainlib=fixups.build(out/'main');parentlib=mmu.build(out/'entry')
 original_reference=mmu.reference
 text=inspect.getsource(original_reference)
 marker="r=LoaderBacking(c['plan']);r.write(c['bootargs_address'],bytes.fromhex(c['partial_bootargs']))"
 assert marker in text
 text=text.replace(marker,"c=copy.deepcopy(c);r=LoaderBacking(c['plan']);publication=publish(r,c,'independent')")
 marker="publication=prepublish(r,c)if prepublish is not None else None"
 assert marker in text;text=text.replace(marker,"assert prepublish is None")
 text=text.replace("if prepublish is not None:data['prepublication']=publication","data['prepublication']=publication")
 text=text.replace("**({'prepublication':publication}if prepublish is not None else{})","prepublication=publication")
 ns=dict(vars(mmu),publish=publish);exec(compile(text,__file__+':own-source-entry-C','exec'),ns)
 def wrapped(lib,cc,tp,pp,**kw):return ns['reference'](lib,cc,tp,pp,**kw)
 try:
  mmu.reference=wrapped
  return fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=continuation)
 finally:mmu.reference=original_reference

def compare(c,stages,t,g,out):
 errors=[];mt=stages[3];r=g['result']
 for key in('strict','architecture','architecture_events','accesses','overlays'):
  if g[key]!=mt[key]:errors.append('physical-MMU '+key)
 for key in('pc','sp','nzcv'):
  if r[key]!=mt['frame'][key]:errors.append('physical-MMU '+key)
 wrong=[j for j in range(31)if r['defined_mask']>>j&1 and r['x'][j]!=mt['frame']['x'][j]]
 if wrong:errors.append('physical-MMU GPR '+str(wrong))
 if g['prepublication']!=stages[0]['prepublication']:errors.append('own source and software-tail publications')
 main=fixups.compare(c,t,g,out);errors+=main['errors']
 p=g['prepublication'];address=p['entry_X0'];expected_va=(address+c['fields']['virt_base']-c['fields']['phys_base'])&fixups.M
 if g['continuation']['result']['x'][1]!=expected_va:errors.append('physical X0 to actual main X1')
 first=next(a for a in g['accesses']if a[0]=='r')
 if first[1:4]!=[fixups.pa(c,0x6b010),address,8]:errors.append('first physical BootArgs read')
 words=sum(s.get('new_original_words',s.get('executed_original_words',0))for s in stages)+t['instructions']
 row=dict(status='FAIL'if errors else'PASS_SOURCE_SLOT_PHYSICAL_MMU_FULL438',errors=errors,
  new_original_words=words,old_guest_scopes_reexecuted=0,entry_X0=hex(address),actual_main_X1=hex(expected_va),
  first_read=dict(pc=hex(first[1]),PA=hex(first[2]),width=first[3]),source_published_bytes=736,explicit_software_tail_bytes=424,
  final_stop=hex(t['stop']),full438=main,physical_entry_and_main_same_own_producer=True,
  source_bytes_preserved=True,source_ADT='own final source ADT; analysis tree not published in this experiment',
  source_vendor_semantics='existing explicit pinned community software CPU domain',native_boot_admission=False)
 save(out/'checks.json',row);return row

def main():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--output',type=Path,default=Q/'sptm-entry-source-slot');a.add_argument('--reference-name',default='C-v1');a.add_argument('--targets-only',action='store_true');args=a.parse_args()
 out=args.output.resolve();assert out.is_dir(),'G-backed output directory required'
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='own source r2 slot feeds actual physical entry and survives as main X1 through own MMU/full438',expected='first6B010 reads own300907C000; actual entry tables/keys/translation/fixups match independent C; source736 bytes retained, explicit424 software tail',reject='old frame patched, saved target RAM or keys into C, source slot assumed instead of produced, source wire replaced by analysis writer, hardware semantics guessed',native_boot_admission=False))
 stages,t=originals(c,out)
 if args.targets_only:return
 co=out/args.reference_name;co.mkdir(exist_ok=True);path=co/'reference.json.gz'
 if path.exists():g=load(path)
 else:g=reference(c,stages,co);compressed(path,g)
 row=compare(c,stages,t,g,co);print(row,flush=True);assert not row['errors'],row['errors']

if __name__=='__main__':main()
