"""Raw source producer -> real relocated main BootArgs copy, publication strict."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct
from pathlib import Path
import sptm_loader_handoff as handoff
import sptm_memmove_relocated_check as live
from vnode_reference_check import U,Bus,Read,Write,Action,load,save,compressed
Q=live.Q;HERE=live.HERE;boot=live.boot;fixups=live.fixups

def fixture(revision=2):
 c=boot.fixture();raw=load(Q/'sptm-loader-late/inputs.json');raw=next(v for v in raw if v['name']=='software-existing-love-published')
 assert raw['tail_input']['prefix']==c['plan']
 # Explicit copy-function argument constraint, checked against each runner's
 # own producer address. The physical _start pointer handoff is not asserted.
 source_slot=0x300907c000;va=source_slot-c['fields']['phys_base']+c['fields']['virt_base'];b=fixups.base(c)
 if revision!=2:
  raw=copy.deepcopy(raw);value=handoff.lc.late.ba.schema(2).parse(bytes.fromhex(raw['bootargs_raw']));value.revision=revision
  raw['bootargs_raw']=handoff.lc.late.ba.schema(revision).build(value).hex();raw['name']='explicit-revision-'+str(revision)+'-late-source-input'
 c.update(name='source-publication-main-copy-unpublished-tail',producer_raw=raw,source_slot_constraint=source_slot,
  helper_abi=dict(entry=b+0x73670,ret=b+0x73698,x={'1':va}),helper_blocks=[],helper_ranges=[[0x73670,0x73698],[0x6bb30,0x6bdfc],[0x6dc28,0x6dc30]],
  source_host_devtree_size=0x4c000,function_connection='explicit main73670 function ABI after same raw MMU/full438 ancestor; X1 receives own source-published BootArgs address',native_boot_admission=False)
 return c

def source_services(c,which):
 s=dict(implementation=which,host_devtree_size=c['source_host_devtree_size'])
 if which!='original':s.update(late_components=handoff.lc.components(),final_library=handoff.final.load_library(Q/'sptm-adt-source/build/adt_source.so'))
 return s

def bind(c):return live.bind(c)

def original(c,parent,out):
 products={}
 def publish(reader,cc):
  p=handoff.produce(cc['producer_raw'],reader.read,reader.write,source_services(cc,'original'));assert p['status']=='PUBLISHED',p['pending']
  assert p['BootArgs_address']==cc['source_slot_constraint'];guard=handoff.PublishedBootArgs(reader,p).install();products.update(producer=p,published_view=guard.state())
  save(out/'source-producer-original.json',products)
 # Same original-only MMU parent recovery as the existing raw-helper harness.
 # Only the declaration hook is replaced by the source producer on its reader.
 text=inspect.getsource(live.original);ns=dict(vars(live),declare_raw=publish)
 exec(compile(text,__file__+':own-source-original','exec'),ns)
 t=ns['original'](c,parent,out,bind_fn=bind);t.update(products);return t

def reference(c,stages,out):
 lib=live.build(out/'consumer');mainlib=fixups.build(out/'main');parentlib=fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind)
  p=handoff.produce(c['producer_raw'],ctx['reader'].read,ctx['domain'].write_physical,source_services(c,'independent'))
  assert p['status']=='PUBLISHED'and p['BootArgs_address']==c['source_slot_constraint']
  guard=handoff.PublishedBootArgs(ctx['reader'],p).install();f=h['helper_frame'];f['x'][1]=p['BootArgs_address']-c['fields']['phys_base']+c['fields']['virt_base']
  r=boot.Result();x=(U*31)(*f['x']);q=(U*64)(*struct.unpack('<64Q',bytes.fromhex(f['q'])))
  lib.vm_sptm_main_bootargs_reference(C.byref(h['helper_bus']),f['pc'],x,q,f['sp'],f['nzcv'],8,h['helper_invoke'],None,C.byref(r))
  # This vector path defines X0..5/X8/X28/LR. It never reads or defines X6;
  # that caller-volatile register remains unknown in the C ancestor contract.
  data=live.finish(h,r);data['defined_mask']|=sum(1<<j for j in(0,1,2,3,4,5,8,28,30));data.update(producer=p,published_view=guard.state());return copy.deepcopy(data)
 return fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)

def own_result(g):
 while 'producer'not in g:g=g['continuation']
 return g

def compare(c,t,g,out):
 own=own_result(g);r=own['result'];errors=list(own['errors']);differences={}
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys','producer','published_view'):
  if t[key]!=own[key]:
   errors.append(key)
   if key in('accesses','translated_accesses'):
    a,z=t[key],own[key];j=next((i for i,(x,y)in enumerate(zip(a,z))if x!=y),min(len(a),len(z)));differences[key]=dict(index=j,original=a[max(0,j-2):j+3],C=z[max(0,j-2):j+3],counts=[len(a),len(z)])
   else:differences[key]='different'
 if t['strict']!=own['strict']:errors.append('strict');differences['strict']=[t['strict'],own['strict']]
 f=t['strict_before_frame'];wrong=[j for j in range(31)if own['defined_mask']>>j&1 and f['x'][j]!=r['x'][j]]
 if wrong:errors.append('known GPR');differences['known_GPR']={j:[f['x'][j],r['x'][j]]for j in wrong}
 if(f['pc'],f['sp'],f['nzcv'])!=(r['pc'],r['sp'],r['nzcv']):errors.append('PC/SP/NZCV')
 if bytes.fromhex(f['q'])!=b''.join(v.to_bytes(8,'little')for v in r['q']):errors.append('all SIMD')
 if(t['status'],t['stop'])!=(r['status'],r['stop']):errors.append('status/stop')
 p=own['producer'];expected=len(bytes.fromhex(c['producer_raw']['bootargs_raw']));revision=struct.unpack_from('<H',bytes.fromhex(c['producer_raw']['bootargs_raw']))[0]
 assert p['BootArgs_retired_length']==expected and p['ADT_retired_length']==3664
 assert t['strict'][0][2]==p['BootArgs_address']+expected and t['strict'][0][3]==8
 assert not own['calls']and r['copy_size']==0x488
 result=dict(status='FAIL'if errors else'PASS_SPTM_LOADER_HANDOFF_PUBLICATION',errors=errors,new_original_consumer_words=t['instructions'],reused_original_ancestor_words=24945+7289,
  ordered_accesses=len(t['accesses']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),PAuth_events=len(t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],source_bootargs_revision=revision,source_bootargs_address=hex(p['BootArgs_address']),source_bootargs_published_bytes=p['BootArgs_retired_length'],source_ADT_address=hex(p['ADT_address']),source_ADT_bytes=p['ADT_retired_length'],source_top=hex(p['top']),unpublished_copy_range=[hex(v)for v in own['published_view']['unpublished_copy_range']],unpublished_copy_bytes=0x488-expected,destination_retired_store_bytes=r['store_bytes'],pending_calls=t['pending'],all_private_RAM_compared=True,full_SIMD_at_fault_compared=True,old_guest_scopes_reexecuted=0,old_C_checks_reexecuted=0,native_boot_admission=False,physical_entry_pointer_connection=False)
 save(out/'difference.json',dict(errors=errors,differences=differences));save(out/'checks.json',result);return result

def cold_original(c,out):
 import sptm_entry_tables_check as tables
 state={}
 def install(reader,cc):
  p=handoff.produce(cc['producer_raw'],reader.read,reader.write,source_services(cc,'original'));assert p['status']=='PUBLISHED'
  guard=handoff.PublishedBootArgs(reader,p).install();state.update(producer=p,published_view=guard.state());save(out/'source-producer-original.json',state)
  return reader.read(p['BootArgs_address'],p['BootArgs_retired_length'])
 text=inspect.getsource(tables.original);marker="args=bytes.fromhex(c['partial_bootargs']);reader.write(c['bootargs_address'],args)";assert marker in text
 text=text.replace(marker,'args=install(reader,c)');ns=dict(vars(tables),install=install)
 exec(compile(text,__file__+':cold-source-original','exec'),ns);t=ns['original'](c,out);t.update(state);return t

def cold_reference(c,out):
 import sptm_entry_control_check as control
 import unicorn as uc
 from unicorn import arm64_const as A
 from sptm_loader_backing import LoaderBacking,Unbacked
 lib=control.build(out/'seed');reader=LoaderBacking(c['plan'])
 try:
  producer=handoff.produce(c['producer_raw'],reader.read,reader.write,source_services(c,'independent'));guard=handoff.PublishedBootArgs(reader,producer).install()
  # Only the first two standard MSRs are reached. Execute their original
  # words on a fresh explicitly declared EL1/MMU-off software CPU; no vendor
  # success domain, saved CPU, key or source bank is involved.
  words=control.bind(c);cpu=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);cpu.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);cpu.reg_write(A.UC_ARM64_REG_PSTATE,5);cpu.cpr_write(3,0,1,0,0,0)
  pages={pc&~0xfff for pc in words}
  for page in pages:cpu.mem_map(page,0x1000)
  for pc,(word,_,_)in words.items():cpu.mem_write(pc,word)
  rows=[];strict=[];actions=[]
  @Read
  def read(_,pc,a,n,value):
   try:raw=reader.read(a,n)
   except Unbacked as e:strict.append([1,pc,e.address,e.width,e.reason]);return 0
   value[0]=int.from_bytes(raw,'little');rows.append(['r',pc,a,n,raw.hex()]);return 1
  @Write
  def write(_,pc,a,n,value):
   raw=(value&((1<<(8*n))-1)).to_bytes(n,'little');reader.write(a,raw);rows.append(['w',pc,a,n,raw.hex()]);return 1
  @Action
  def action(_,kind,pc,operand,result):
   allowed={control.pa(c,0x6b000):0,control.pa(c,0x6b004):15}
   if kind!=13 or pc not in allowed or operand!=allowed[pc]:strict.append([3,pc,int.from_bytes(words[pc][0],'little'),0]);return 0
   cpu.reg_write(A.UC_ARM64_REG_X0,operand);cpu.emu_start(pc,0,count=1);word,mnemonic,operands=words[pc]
   actions.append(dict(pc=pc,word=word.hex(),mnemonic=mnemonic,operands=operands,execution='actual Unicorn instruction'));result[0]=0;return 1
  bus=Bus(None,read,read,write,action);r=control.Result();inp=control.SeedInput(producer['BootArgs_address'],0x77770000,0)
  lib.vm_sptm_entry_seed_reference(C.byref(bus),c['image_load_base'],C.byref(inp),C.byref(r));cpu.reg_write(A.UC_ARM64_REG_NZCV,r.nzcv)
  return dict(result=control.serial(r),producer=producer,published_view=guard.state(),accesses=rows,strict=strict,architecture_operations=actions,
   PSTATE=cpu.reg_read(A.UC_ARM64_REG_PSTATE),SCTLR_EL1=cpu.cpr_read(3,0,1,0,0),overlays=reader.state()['overlays'],target_state_imported=False)
 finally:reader.close()

def cold_main(c,out,args):
 out=out/'cold-entry';out.mkdir(exist_ok=True);c=copy.deepcopy(c);c.update(name='revision3-source-cold-entry',bootargs_address=c['source_slot_constraint'])
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='r3 actual first64>=3 takes cold6B01C debug-pointer load before main copy; source r3 writer ends exactly at that missing8-byte field',expected='own raw source publication, eight actual entry instructions then read at BootArgs+480; existing independent entry_seed and two actual standard MSRs match; no tables/PAuth/MMU/main reached',reject='zero pointer guessed, main-only ABI diagnostic presented as earliest cold boundary, saved CPU/keys imported, native revision claimed',native_boot_admission=False))
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c;tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,cold_original(c,out))
 t=load(tp);print(dict(cold_words=t['executed_original_words'],strict=t['strict']),flush=True)
 if args.target_only:return
 co=out/args.reference_name;co.mkdir(exist_ok=True)
 for name in('sptm_loader_handoff.py','sptm_loader_handoff_check.py'):
  src=HERE/name;dst=co/name
  if not dst.exists():dst.write_bytes(src.read_bytes())
  assert dst.read_bytes()==src.read_bytes(),'changed code needs a new --reference-name'
 cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,cold_reference(c,co))
 g=load(cp);r=g['result'];errors=[key for key in('producer','published_view','accesses','strict','architecture_operations','overlays')if t[key]!=g[key]];f=t['frame']
 wrong=[j for j in range(31)if r['defined_mask']>>j&1 and r['x'][j]!=f['x'][j]]
 if wrong:errors.append('known GPR')
 if(f['pc'],f['sp'],f['nzcv'],f['PSTATE'],f['SCTLR_EL1'])!=(r['pc'],r['sp'],r['nzcv'],g['PSTATE'],g['SCTLR_EL1']):errors.append('CPU state')
 assert t['strict'][0][1]==c['image_load_base']+0x6b01c-0x4000 and t['strict'][0][2]==c['source_slot_constraint']+0x480
 result=dict(status='FAIL'if errors else'PASS_SPTM_SOURCE_R3_COLD_ENTRY',errors=errors,new_original_words=t['executed_original_words'],strict=t['strict'],producer_revision=3,BootArgs_published_bytes=g['producer']['BootArgs_retired_length'],unpublished_pointer=[hex(v)for v in g['published_view']['unpublished_copy_range']],known_mask=hex(r['defined_mask']),actual_standard_MSRs=len(g['architecture_operations']),ordered_accesses=len(g['accesses']),all_mutable_physical_bytes=sum(len(v['data'])//2 for v in g['overlays']),physical_entry_pointer_from_own_producer=True,MMU_enabled=False,main_reached=False,native_boot_admission=False,old_guest_scopes_reexecuted=0)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result,flush=True);assert not errors,(errors,wrong)

def main():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--output',type=Path,default=Q/'sptm-loader-handoff-publication');a.add_argument('--reference-name',default='C-v1');a.add_argument('--target-only',action='store_true');a.add_argument('--revision',type=int,choices=(2,3),default=2);a.add_argument('--cold-entry',action='store_true');args=a.parse_args();out=args.output;assert out.is_dir()
 if args.revision!=2:out=out/('revision'+str(args.revision));out.mkdir(exist_ok=True)
 if args.cold_entry:
  assert args.revision==3,'this new cold scope is the r3 debug-pointer dependency'
  return cold_main(fixture(args.revision),out,args)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='own raw source21+runtime tail+late+finalADT publication exposes the genuine main copy extent versus the selected raw BootArgs revision; no allocation/A5/trailer becomes source publication',expected='same raw MMU/full438 ancestor reused; source independently publishes raw r2=736 or r3=1152 BootArgs and3664 ADT; target vector source read stops at published end after partial destination stores; C own raw producers/realPAuth/VA-PA/allRAM agree',revision=args.revision,reject='target source outputs/Frame/keys fed into C, unpublished trailer supplied, source192 entropy/F600 TrustCache changed, raw backing silently published, or physical _start pointer continuity claimed',consumer_entry='explicit main73670 function ABI, X1 own source address',native_boot_admission=False))
 c=fixture(args.revision);ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,parent=boot.replay_prefix(c,out)
 tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if args.target_only:return
 co=out/args.reference_name;co.mkdir(exist_ok=True)
 for name in('sptm_loader_handoff.py','sptm_loader_handoff_check.py'):
  src=HERE/name;dst=co/name
  if not dst.exists():dst.write_bytes(src.read_bytes())
  assert dst.read_bytes()==src.read_bytes(),'changed code needs new --reference-name'
 cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result
if __name__=='__main__':main()
