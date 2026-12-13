"""Own source top -> explicit BootArgs writer -> actual main copy and DT/entropy."""
from __future__ import annotations
import argparse,copy
from pathlib import Path
import sptm_main_ctrr_cold_source_check as cold
import sptm_loader_handoff_check as loader
import sptm_boot_publication_check as publication
from vnode_reference_check import load,save,compressed

tail=cold.tail;entropy=tail.entropy;header=entropy.header;dtmain=entropy.dtmain
boot=entropy.boot;fixups=entropy.fixups;Q=entropy.Q
SOURCE=Q/'sptm-main-arm-io-ctrr/lineage/producer/prefix'

def fixture():
 c=cold.fixture();c.update(name='source-top-through-main-copy',producer_raw=loader.fixture()['producer_raw'],
  source_host_devtree_size=0x4c000,source_top_constraint=0x3009080000,
  source_top_connection='explicit source-top output to software BootArgs writer; original analysis tree and explicit424B trailer; not native source BootArgs admission')
 for layout in(c['complete_source_input']['layout'],c['publication']['bootargs_layout']):layout['top_of_kernel_data']=c['source_top_constraint']
 c['complete_source_input']['top_origin']='own handoff.produce top output; explicit component scheduling ABI'
 return c

def publish(reader,c,which,out):
 """Both implementations publish into their own reader before guest use."""
 p=loader.handoff.produce(c['producer_raw'],reader.read,reader.write,loader.source_services(c,which))
 assert p['status']=='PUBLISHED'and p['top']==c['source_top_constraint']
 pc=copy.deepcopy(c['publication']);pc['bootargs_layout']['top_of_kernel_data']=p['top'];writes=[]
 def write(a,data):
  data=bytes(data);reader.write(a,data);writes.append(dict(address=a,length=len(data),data=data.hex()));return True
 if which=='original':
  r=publication.original(pc);assert not r['status']
  for e in r['writes']:write(e['address'],bytes.fromhex(e['data']))
 else:
  build=out/'publication';build.mkdir(parents=True,exist_ok=True)
  libpath=build/'boot_publication.so'
  if not libpath.exists():publication.build(build)
  r=publication.reference(pc,write,publication.load_library(libpath));assert not r['status']
 assert len(writes)==2
 wire=bytes.fromhex(writes[0]['data'])+bytes.fromhex(c['complete_source_input']['trailer'])
 assert len(wire)==0x488 and wire[:32].hex()==c['partial_bootargs'][:64]
 write(c['bootargs_address']+len(bytes.fromhex(writes[0]['data'])),bytes.fromhex(c['complete_source_input']['trailer']))
 assert int.from_bytes(reader.read(c['bootargs_address']+32,8),'little')==p['top']
 return dict(producer=p,component_writes=writes,source_top=p['top'],software_BootArgs_address=c['bootargs_address'],
  connection=c['source_top_connection'],native_boot_admission=False)

def original_copy(c,out):
 stages,parent=boot.replay_prefix(c,out)
 reader=dtmain.LoaderBacking(c['plan'])
 try:
  for b in parent['overlays']:reader.write(b['address'],bytes.fromhex(b['data']))
  source=publish(reader,c,'original',out);parent=copy.deepcopy(parent);parent['overlays']=reader.state()['overlays']
 finally:reader.close()
 save(out/'source-producer-original.json',source)
 tp=out/'copy-target.json.gz'
 if not tp.exists():compressed(tp,boot.original(c,parent,out))
 return stages,parent,load(tp),source

def after(parent,t):
 own=copy.deepcopy(parent);own['overlays']=copy.deepcopy(t['overlays'])
 f=t.get('helper_return')or t['frame'];own['frame'].update(copy.deepcopy(f))
 own['frame']['nzcv']=f['nzcv']<<28;own['frame']['PSTATE']=(parent['frame']['PSTATE']&~(15<<28))|(f['nzcv']<<28)
 own['frame']['standard_pauth_keys']=t['standard_pauth_keys'];return own

def replay(c,parent,t,out,label,*,known=None):
 """Replay only proved original writes; never install the old final overlay."""
 t=copy.deepcopy(t);f=parent['frame'];initial=t['initial_frame']
 if known is None:
  for k in('x','sp','pc','q'):assert f[k]==initial[k],(label,k)
  assert f['nzcv']>>28==initial['nzcv'],label
 else:
  assert all(f['x'][j]==initial['x'][j]for j in known),(label,'known input')
  assert f['sp']==initial['sp']
 assert f['standard_pauth_keys']==t['standard_pauth_keys']
 w,_,_=tail.bind(c);hw,_,_=header.bind(c);w.update(hw);hw,_,_=cold.prior.descriptors.live.bind(c);w.update(hw);reader=dtmain.LoaderBacking(c['plan']);reads=0
 try:
  for b in parent['overlays']:reader.write(b['address'],bytes.fromhex(b['data']))
  regs=parent['architecture']['registers']
  def walk(a):return fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
  for v in t['fetches']:
   pa,path=walk(v['pc']);assert(pa,path)==(v['physical'],v['path']);assert reader.read(pa,4)==w[v['pc']]==bytes.fromhex(v['word'])
  assert len(t['accesses'])==len(t['translated_accesses'])
  for a,tr in zip(t['accesses'],t['translated_accesses']):
   mode,pc,va,n,data=a;pa,path=walk(va);assert tr==dict(mode=mode,pc=pc,VA=va,PA=pa,bytes=n,path=path)
   if mode=='r':assert reader.read(pa,n).hex()==data,(label,hex(pc),hex(va));reads+=1
   else:reader.write(pa,bytes.fromhex(data))
  t['overlays']=reader.state()['overlays']
 finally:reader.close()
 t.update(newly_executed_words=0,reused_current_scope_words=t['instructions'])
 save(out/(label+'-read-proof.json'),dict(status='PASS',words=t['instructions'],ordered_reads=reads,
  every_fetch_and_VA_PA_checked=True,old_guest_words_executed=0,old_final_overlays_installed=False,ambient_source_writes_retained=True))
 compressed(out/(label+'-target.json.gz'),t);return t

def targets(c,out):
 stages,parent,ct,source=original_copy(c,out);own=after(parent,ct)
 dt=replay(c,own,load(SOURCE/'new-tree-prefix/DT-target.json.gz'),out,'DT');own=after(own,dt)
 ht=load(Q/'sptm-main-seed-header/target.json.gz');known=header.register_proof(c,ht,out)
 ht=replay(c,own,ht,out,'header',known=[0,*range(19,31)])
 # The header's proof defines its outputs and leaves all SIMD untouched.
 post,reads=entropy.replay(c,own,ht);post=entropy.frame_after(post,ht,known=known);post['frame']['x'][1]=c['entropy_capacity']
 et=replay(c,post,load(SOURCE/'first-entropy-target.json.gz'),out,'first-entropy')
 return stages,(ct,dt,ht,et),source,known

def reference(c,stages,out):
 # Existing dependency chain recomputes C copy/DT/header/entropy. Only the
 # initial recipient publication is extended, before its domain is created.
 mmu=fixups.mmu;previous=mmu.reference
 def wrapped(lib,cc,tp,pp,**kw):
  return previous(lib,cc,tp,pp,prepublish=lambda reader,raw:publish(reader,c,'independent',out),**kw)
 try:
  mmu.reference=wrapped
  return entropy.reference(c,stages,out)
 finally:mmu.reference=previous

def main():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--output',type=Path,default=Q/'sptm-main-source-top');a.add_argument('--reference-name',default='C-v1');a.add_argument('--targets-only',action='store_true');args=a.parse_args()
 out=args.output;assert out.is_dir(),'G-backed output required';c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='own handoff source publishes top, which feeds complete software BootArgs writer and actual245word main copy; old DT/header/entropy reads remain identical while source writes and new top survive',expected='original and independent C source publication, copy, DT, header and first entropy agree including all RAM and PAuth; no old guest rerun',reject='postCTRR copied-top patch, saved target state into C, old final overlays restoring old top, native source BootArgs claim',native_boot_admission=False))
 stages,ts,source,known=targets(c,out);print(dict(copy_words=ts[0]['instructions'],source_top=hex(source['source_top']),reused_scopes=[t['instructions']for t in ts[1:]]),flush=True)
 if args.targets_only:return
 co=out/args.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 g=load(cp);checks=[]
 for name,fn in [('copy',lambda d:boot.compare(c,ts[0],g,d)),('DT',lambda d:dtmain.compare(c,ts[1],g,d)),('header',lambda d:header.compare(c,ts[2],g,known,d)),('first-entropy',lambda d:entropy.compare(c,ts[3],g,d))]:
  d=co/name;d.mkdir(exist_ok=True);r=fn(d);checks.append(dict(scope=name,status=r['status'],errors=r['errors']))
 errors=[v['scope']for v in checks if v['errors']]
 if source!=g['prepublication']:errors.append('own source publication')
 copied=fixups.pa(c,0x58278);last=g
 while isinstance(last.get('continuation'),dict):last=last['continuation']
 cells={b['address']+j:x for b in last['overlays']for j,x in enumerate(bytes.fromhex(b['data']))}
 if int.from_bytes(bytes(cells[copied+j]for j in range(8)),'little')!=source['source_top']:errors.append('copied source top')
 row=dict(status='FAIL'if errors else'PASS_SOURCE_TOP_COPY_DT_ENTROPY',errors=errors,checks=checks,source_top=hex(source['source_top']),new_original_words=ts[0]['instructions'],read_proved_original_words=sum(t['instructions']for t in ts[1:]),old_passed_guest_words_executed=0,target_state_imported_into_C=False,native_boot_admission=False,next_scope='second entropy through original main and coldCTRR to post-layout wrapper')
 save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True);assert not errors,errors
if __name__=='__main__':main()
