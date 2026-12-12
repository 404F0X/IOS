"""Fresh Bus: BootKC workspace -> three883D4 descriptors -> pre-MMU88770 data."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_boot_layout_reuse_check as layout
import sptm_boot_descriptor_check as desc
import sptm_boot_workspace_check as workspace
from early_map_inventory_check import replay_read_proof
from zone_submap_producer_check import blocks
from vnode_reference_check import U,Bus,Invoke,load,save,compressed,memory
HERE=Path(__file__).resolve().parent;B=layout.B
WORKSPACE_PARENT=Path('../../sptm-boot-workspace');LAYOUT_PARENT=Path('../../sptm-boot-layout-reuse')

def bind(k=None,*,include_tables=False):
 w={};d={};sources=[]
 modules=[workspace,desc,layout]
 if include_tables:
  import sptm_boot_tables_check as tables
  modules.append(tables)
 for module in modules:
  a,b,s=module.bind(k);sources.append(dict(module=module.__name__,source=s))
  for pc,raw in a.items():
   if pc in w:assert bytes(w[pc])==bytes(raw) and d[pc]==b[pc],('word overlap differs',hex(pc))
   w[pc]=bytes(raw);d[pc]=b[pc]
 return w,d,dict(components=sources,scope='software function scheduling ABI; workspace/descriptor PC-aware,88770 existing data algorithm')

def cold_count(k):
 im=workspace.debug.files(k)['sptm'];a=desc.COUNT;n=4
 for va,vs,off,fs,name in im.segments:
  if va<=a and a+n<=va+vs:
   file_bytes=min(n,max(0,va+fs-a));raw=im.raw[off+a-va:off+a-va+file_bytes]+bytes(n-file_bytes)
   assert not any(raw),('actual initial descriptor count',raw.hex())
   return raw,dict(file=str(im.path),segment=name,file_offset=off+a-va if file_bytes else None,file_bytes=file_bytes,zerofill_bytes=n-file_bytes,declaration='actual original cold descriptor count')
 raise KeyError(hex(a))

def prepare(k=None):
 c=layout.fixture(k);cells=memory(c['blocks']);before={}
 for a,n,label in[(desc.COUNT,4,'descriptor_count'),(B+0x59250,8,'workspace_first'),(B+0x59218,8,'workspace_end')]:before[label]=int.from_bytes(bytes(cells[a+j]for j in range(n)),'little')
 before['descriptor_rows']=bytes(cells[desc.ROWS+j]for j in range(120)).hex()
 raw,proof=cold_count(k);cells.update(enumerate(raw,desc.COUNT));cells.update(enumerate(b'\xa5'*(40*40),desc.ROWS))
 for a in(B+0x59250,B+0x59218):cells.update(enumerate(b'\xa5'*8,a))
 c['blocks']=blocks(cells)
 c['input_sources']=[row for row in c['input_sources']if row['address']not in(desc.COUNT,desc.ROWS,B+0x59250,B+0x59218)]
 c['input_sources']+= [dict(address=desc.COUNT,bytes=4,role='original cold count;883D4 produces all increments',source=proof),dict(address=desc.ROWS,bytes=40*40,role='raw A5 descriptor backing; no completed input descriptors'),dict(address=B+0x59250,bytes=8,role='raw A5 workspace output;738CC owns publication'),dict(address=B+0x59218,bytes=8,role='raw A5 workspace output;738D8 owns publication')]
 c['removed_completed_inputs']=dict(before=before,after=dict(descriptor_count=0,descriptor_rows_initial='A5'*120,workspace_first='A5'*8,workspace_end='A5'*8),cold_count_source=proof)
 ws=workspace.fixture(k);raw_ranges=[(workspace.START,workspace.START+workspace.SPAN),(workspace.STACK,workspace.STACK+0x4000)]+[(B+off,B+off+8)for off in(0x59250,0x59218,0x5b820,0x594e8,0x59af0)]
 immutable_ranges=[(row['address'],row['address']+row['bytes'])for row in ws['workspace_input_sources']]
 merge=[]
 for block in ws['blocks']:
  a=block['address'];raw=bytes.fromhex(block['data']);same=kept=added=0
  for j,v in enumerate(raw):
   p=a+j
   if p not in cells:cells[p]=v;added+=1
   elif any(lo<=p<hi for lo,hi in raw_ranges):kept+=1
   else:assert cells[p]==v,('workspace immutable/input overlap differs',hex(p));same+=1
  merge.append(dict(address=a,bytes=len(raw),identical_input_overlap=same,raw_recipient_bytes_retained=kept,added=added,immutable=any(lo<=a and a+len(raw)<=hi for lo,hi in immutable_ranges)))
 c['blocks']=blocks(cells);c['private_ranges']+=ws['private_ranges'];c['cpu_profile']=copy.deepcopy(ws['cpu_profile'])
 c['workspace_input_sources']=copy.deepcopy(ws['workspace_input_sources'])
 desc.declare_inputs(k,c)
 c['composed_input_sources']=dict(layout='fresh sptm_boot_layout_reuse.fixture; completed descriptor/workspace fields replaced before all execution',workspace='raw sptm_boot_workspace.fixture inputs/storage and immutable literals',workspace_merge=merge,descriptor='raw declaration, input arguments only from c.descriptors')
 c.update(name='software-workspace-descriptors-to-real-root',native_boot_admission=False,old_LAB_state_imported=False,successful_callee_services=0,
  semantic_scope='explicit software function scheduling: PC-aware workspace/descriptor; existing88770 data algorithm final-RAM/products only',
  dispatch_ABI='independent software function Frames scheduled on one Bus; original main caller control flow is not reconstructed')
 after=memory(c['blocks']);assert all(after[desc.ROWS+j]==0xa5 for j in range(40*40))
 assert bytes(after[desc.COUNT+j]for j in range(4))==bytes(4)
 assert all(after[B+off+j]==0xa5 for off in(0x59250,0x59218)for j in range(8))
 return c

def stages(c):
 yield 'workspace',workspace,workspace.abi(c)
 for j,row in enumerate(c['descriptors']):
  a=desc.abi(c,name=row['pointer'],kind=row['kind'],physical=row['physical'],pages=row['pages'],flags=row['flags'])
  a['stop_pc']=a['registers'][30]
  yield 'descriptor-'+str(j),desc,a
 yield 'layout-prefix',layout,layout.abi(c)

def read_proof(q,t,old,w,source,receipt):
 keys=['entry','registers','sp','initial_q','initial_nzcv','unicorn_cpu_model','profile','software_profile','architecture']
 if 'cpu_profile'in old:keys.append('cpu_profile')
 assert all(q[n]==old[n]for n in keys),'initial software CPU/ABI differs'
 oldwords={row[0]:bytes.fromhex(row[1])for row in source['words']};assert all(bytes(w[pc])==oldwords[pc]for pc in t['trace']),'executed original word differs'
 recipient=copy.deepcopy(q);proof=replay_read_proof(recipient,t['accesses']);result=copy.deepcopy(t);result['blocks']=recipient['blocks'];result['cached_original_prefix']=True
 save(receipt,dict(status='PASS',CPU_keys_equal=keys,all_executed_words_equal=True,all_ordered_reads_equal=True,accesses=len(proof),architecture_events=t['architecture_events'],reused_words=t['instructions'],new_original_words=0))
 return result

def originals(c,k,out,workspace_parent,layout_parent):
 results=[];previous=None
 for label,module,a in stages(c):
  q=copy.deepcopy(c);q.pop('stop_pc',None);q.update(a)
  if previous:q['blocks']=copy.deepcopy(previous['blocks'])
  ip=out/(label+'-input.json.gz');tp=out/(label+'-target.json.gz');legacy=None
  if label.startswith('descriptor-')and ip.exists()and load(ip).get('stop_pc')!=desc.RETURN:
   legacy=(ip,tp);ip=out/(label+'-return-input.json.gz');tp=out/(label+'-return-target.json.gz')
  if not ip.exists():compressed(ip,q)
  q=load(ip);w,d,_=module.bind(k)
  if not tp.exists():
   target=None
   if legacy:
    # The first driver inherited88770's stop_pc. Its raw target actually
    # executed RETAB, then reported an unbound opaque return PC. Keep that
    # failed record and classify its exact existing Frame at the proper ABI
    # boundary after a complete CPU/word/read proof; no guest word is rerun.
    save(out/'return-boundary-correction-experiment.json',dict(hypothesis='inherited layout stop metadata let the descriptor oracle probe past its already executed RETAB',expected='same inputCPU/words/allreads; finalPC=opaqueX30 and last executed word88450RETAB; corrected stop needs no guest instruction',reject='any differing input/read/return Frame, real callee dependency, or nonRETAB final word',original_instructions_reexecuted=0))
    bad=load(legacy[1]);assert bad['status']==4 and bad['stop']==desc.RETURN and bad['frame']['pc']==desc.RETURN and bad['frame']['x'][30]==desc.RETURN
    assert bad['trace'][-1]==B+0x88450 and d[B+0x88450][0]=='retab'and bad['pending'][-1]['target']==desc.RETURN
    oldsource=next(row['source']for row in load(out/'source.json')['components']if row['module']==desc.__name__)
    target=read_proof(q,bad,load(legacy[0]),w,oldsource,out/(label+'-return-read-proof.json'))
    target.update(status=0,strict=[],pending=[],cached_original_prefix=False,reclassified_actual_opaque_return=True,raw_original_target=str(legacy[1]),original_words_executed_current_experiment=bad['instructions'])
   if label in('workspace','layout-prefix'):
    if label=='workspace':
     old=next(row for row in load(workspace_parent/'inputs.json.gz')if row['name']=='software-BootKC-rs-workspace');parent=workspace_parent;target_name='software-BootKC-rs-workspace-target.json.gz'
    else:old=load(layout_parent/'input.json.gz');parent=layout_parent;target_name='target.json.gz'
    try:target=read_proof(q,load(parent/target_name),old,w,load(parent/'source.json'),out/(label+'-read-proof.json'))
    except(AssertionError,KeyError)as e:save(out/(label+'-read-proof-not-reusable.json'),dict(reason=repr(e),source_target=str(parent/target_name),next='execute only this changed-input stage'))
   if target is None:
    target=workspace.zero.original(q,w,d)if label=='workspace'else module.original(q,w,d)
   compressed(tp,target)
  t=load(tp);assert not t['status']and not t['strict']and not t['pending'],(label,t['strict'],t['pending'])
  assert t['stop']==(workspace.END if label=='workspace'else layout.BOUNDARY if label=='layout-prefix'else desc.RETURN)
  results.append(t);previous=t
 return results

def reference(lib,c):
 current=copy.deepcopy(c);results=[]
 for label,module,a in stages(c):
  current.pop('stop_pc',None);current.update(a);g=module.reference(lib,current)
  assert not g['status']and not g['strict']and not g['calls'],(label,g)
  current['blocks']=g['blocks'];results.append(dict(stage=label,result=g))
 return dict(status=0,stop=results[-1]['result']['stop'],stages=results,blocks=current['blocks'],successful_callee_services=0,target_output_RAM_imported=False,source_ABI_descriptors=c['descriptors'])

def compare(c,ts,g,out):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 access_count=0
 for stage,t in zip(g['stages'],ts):
  label=stage['stage'];r=stage['result'];tm,gm=memory(t['blocks']),memory(r['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]];diff={}
  if label!='layout-prefix':
   ta,ga=beats(t['accesses']),beats(r['accesses']);access_count+=len(ta)
   if ta!=ga:
    j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));diff=dict(index=j,original=ta[max(0,j-2):j+6],C=ga[max(0,j-2):j+6],counts=[len(ta),len(ga)])
   assert(r['status'],r['stop'],r['strict'])==(t['status'],t['stop'],t['strict'])
   assert r['architecture_events']==t['architecture_events']
   if label.startswith('descriptor-'):assert r['result']['returned']and r['result']['value']==t['frame']['x'][0]
  save(out/(label+'-difference.json'),dict(public_accesses=diff,RAM=ram[:40],original_strict=t['strict'],C_status=r['status'],data_only_C=label=='layout-prefix'))
  assert not ram and not diff,(label,ram[:40],diff)
 target_products=layout.products(dict(c,blocks=ts[-1]['blocks']));C_products=layout.products(dict(c,blocks=g['blocks']));assert target_products==C_products
 tm,gm=memory(ts[-1]['blocks']),memory(g['blocks']);integer=lambda a,n=8:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
 assert integer(desc.COUNT,4)==3 and integer(B+0x59250)==B+0x104000 and integer(B+0x59218)==B+0x140000
 assert all(gm[workspace.START+j]==0 for j in range(workspace.SPAN))
 return dict(status='PASS_REAL_WORKSPACE_DESCRIPTORS_LAYOUT_INVENTORY',new_original_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),reused_original_words=sum(t['instructions']for t in ts if t.get('cached_original_prefix')),total_logical_words=sum(t['instructions']for t in ts),PC_aware_public_accesses=access_count,applicable_RAM_bytes=sum(not private(a)for a in tm),target_products=target_products,C_products=C_products,workspace=dict(start=workspace.START,span=workspace.SPAN,first=integer(B+0x59250),end=integer(B+0x59218),zero_bytes=workspace.SPAN),descriptor_count=integer(desc.COUNT,4),stage_words=[dict(stage=label,words=t['instructions'],reused=t.get('cached_original_prefix',False))for(label,_,_),t in zip(stages(c),ts)],native_boot_admission=False,successful_callee_services=0,target_output_RAM_imported=False,old_LAB_state_imported=False,prefix_ordered_PC_equivalence_claimed=False,prefix_full_CPU_equivalence_claimed=False)

def prepare_tables(k=None):
 import sptm_boot_tables_check as tables
 c=prepare(k);before=memory(c['blocks']);tables.declare_inputs(k,c);after=memory(c['blocks'])
 ranges=[(B+0xfc80+level*0x38+0x10,16,'immutable level geometry')for level in range(1,4)]
 ranges += [(B+0x5bb57+c['descriptors'][0]['kind']*0x38,1,'immutable target kind attribute'),(B+0x1ac000,0x4000,'raw A5 next pool2 page')]
 assert all(after[a]==v for a,v in before.items()),'tables declaration changed an earlier input'
 added=[a for a in after if a not in before];assert all(any(lo<=a<lo+n for lo,n,_ in ranges)for a in added),'unexpected table input/result admission'
 assert all(after[a]==0xa5 for a in added if B+0x1ac000<=a<B+0x1b0000)
 c['tables_earliest_admissions']=[dict(address=a,bytes=n,role=role,new_bytes=sum(p not in before for p in range(a,a+n)))for a,n,role in ranges]
 return c

def tables_originals(c,k,out,inventory_parent,tables_parent):
 import sptm_boot_tables_check as tables
 ts=[];previous=None;inventory_source=load(inventory_parent/'source.json')
 for label,module,a in stages(c):
  q=copy.deepcopy(c);q.pop('stop_pc',None);q.update(a)
  if previous:q['blocks']=copy.deepcopy(previous['blocks'])
  ip=out/(label+'-input.json.gz');tp=out/(label+'-target.json.gz')
  if not ip.exists():compressed(ip,q)
  q=load(ip);w,d,_=module.bind(k)
  if not tp.exists():
   stem=label+'-return'if label=='descriptor-0'and(inventory_parent/(label+'-return-target.json.gz')).exists()else label
   oldip=inventory_parent/(stem+'-input.json.gz');oldtp=inventory_parent/(stem+'-target.json.gz');source=next(row['source']for row in inventory_source['components']if row['module']==module.__name__)
   try:t=read_proof(q,load(oldtp),load(oldip),w,source,out/(label+'-read-proof.json'))
   except(AssertionError,KeyError)as e:
    save(out/(label+'-read-proof-not-reusable.json'),dict(reason=repr(e),source_target=str(oldtp),next='execute only this changed-input stage'))
    t=workspace.zero.original(q,w,d)if label=='workspace'else module.original(q,w,d)
   compressed(tp,t)
  t=load(tp);assert not t['status']and not t['strict']and not t['pending'],(label,t['strict']);ts.append(t);previous=t
 for label,entry in [('reserve',tables.RESERVE),('commit',tables.COMMIT)]:
  q=copy.deepcopy(c);q['blocks']=copy.deepcopy(previous['blocks']);q.pop('stop_pc',None);q.update(tables.abi(q,entry,frame=previous['frame']))
  ip=out/(label+'-input.json.gz');tp=out/(label+'-target.json.gz')
  if not ip.exists():compressed(ip,q)
  q=load(ip);w,d,_=tables.bind(k)
  if not tp.exists():
   oldip=tables_parent/(label+'-input.json.gz');oldtp=tables_parent/(label+'-target.json.gz')
   try:t=read_proof(q,load(oldtp),load(oldip),w,load(tables_parent/'source.json'),out/(label+'-read-proof.json'))
   except(AssertionError,KeyError)as e:
    save(out/(label+'-read-proof-not-reusable.json'),dict(reason=repr(e),source_target=str(oldtp),next='execute only this changed-input stage'));t=tables.permissions.original(q,w,d)
   compressed(tp,t)
  t=load(tp)
  if label=='reserve':assert not t['status']and t['stop']==tables.RETURN and not t['pending']
  else:assert t['strict']==[[3,B+0x88208,0xd5033bbf,0]]and not t['pending']
  ts.append(t);previous=t
 return ts

def tables_reference(lib,c):
 import sptm_boot_tables_check as tables
 inventory=reference(lib,c) # All five producers execute exactly once from earliest.
 own=copy.deepcopy(c);own['blocks']=inventory['blocks'];results=[]
 for label,entry in [('reserve',tables.RESERVE),('commit',tables.COMMIT)]:
  own.pop('stop_pc',None);a=tables.abi(own,entry);own.update(a)
  # VA/PA come from this C recipient's produced descriptor. Commit selects
  # attribute through its own metadata.kind and immutable target type byte.
  g=tables.reference(lib,own);results.append(dict(stage=label,ABI=a,result=g));own['blocks']=g['blocks']
  if label=='reserve':assert not g['status']and g['result']['returned']and not g['strict']and not g['calls']
  else:assert g['strict']==[[3,B+0x88208,0xd5033bbf,0]]and not g['calls']
 return dict(inventory=inventory,tables=results,blocks=own['blocks'],target_output_RAM_imported=False,prefix_runs_from_earliest=1)

def tables_main(a):
 import sptm_boot_tables_check as tables
 out=a.output or Path('../../sptm-boot-inventory-tables-composed');out.mkdir(parents=True,exist_ok=True)
 assert load(a.inventory_parent/'checks.json')['status']=='PASS_REAL_WORKSPACE_DESCRIPTORS_LAYOUT_INVENTORY'
 assert load(a.tables_parent/'checks.json')['status']=='PASS_SPTM_BOOT_TABLES'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='one earliest raw Bus can produce workspace/descriptors/root inventory then actual reserve/commit PTE/refcount stores before first unknownDMB',expected='only immutable geometry/type byte and rawA5 next-table page added; C runs workspace/descriptors/prefix once then tables without reseeding; original scopes reused only with CPU/words/fullread proof',reject='root/PTE/metadata result seeded, any PC-aware public access/architecture/strict or finalRAM/product difference, successful service or completedDMB',software_function_scheduling_ABI=True,prefix_data_semantics_only=True,native_boot_admission=False))
 _,_,source=bind(a.firmware,include_tables=True)
 if not(out/'source.json').exists():save(out/'source.json',source)
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,prepare_tables(a.firmware))
 c=load(ip)
 if not(out/'earliest-admissions.json').exists():save(out/'earliest-admissions.json',dict(output_removal=c['removed_completed_inputs'],tables_only_additions=c['tables_earliest_admissions'],tables_sources=c['tables_sources']))
 ts=tables_originals(c,a.firmware,out,a.inventory_parent,a.tables_parent)
 labels=[label for label,_,_ in stages(c)]+['reserve','commit']
 if a.targets_only:print([dict(stage=label,words=t['instructions'],reused=t.get('cached_original_prefix',False),strict=t['strict'])for label,t in zip(labels,ts)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';units=[HERE/n for n in('sptm_boot_workspace.c','sptm_debug_header.c','sptm_bzero.c','sptm_boot_descriptor.c','sptm_boot_tables.c','sptm_boot_allocate.c','sptm_page_permissions.c')]+[HERE.parent/'sptm_startup_memory'/n for n in('boot_layout.c','allocator.c')]
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(p)for p in units],'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()))
 for symbol,module in [('vm_sptm_boot_workspace_reference',workspace),('vm_sptm_boot_descriptor_reference',desc),('vm_sptm_boot_tables_reference',tables)]:getattr(lib,symbol).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(module.Result)]
 lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(layout.Services),U,U,U,U,U,C.POINTER(layout.Result)]
 cp=co/'C-result.json.gz'
 if not cp.exists():compressed(cp,tables_reference(lib,c))
 g=load(cp);base=compare(c,ts[:5],g['inventory'],co);save(co/'inventory-prefix-checks.json',base)
 rows=[]
 for row,t in zip(g['tables'],ts[5:]):
  label=row['stage'];q=load(out/(label+'-input.json.gz'));r=tables.compare(q,t,row['result'],co,label);assert not r['errors'],r
  r.update(logical_words=t['instructions'],new_original_words=0 if t.get('cached_original_prefix')else t['instructions'],reused_original_words=t['instructions']if t.get('cached_original_prefix')else 0);rows.append(r)
 target=tables.products(dict(c,blocks=ts[-1]['blocks']));own=tables.products(dict(c,blocks=g['blocks']));assert target==own
 tm,gm=memory(ts[-1]['blocks']),memory(g['blocks']);private=lambda p:any(lo<=p<hi for lo,hi in c['private_ranges']);assert all(private(p)or gm[p]==v for p,v in tm.items())
 result=dict(status='PASS_EARLIEST_WORKSPACE_INVENTORY_TABLES',new_original_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),reused_original_words=sum(t['instructions']for t in ts if t.get('cached_original_prefix')),total_logical_words=sum(t['instructions']for t in ts),PC_aware_public_accesses=base['PC_aware_public_accesses']+sum(r['public_accesses']for r in rows),applicable_RAM_bytes=sum(not private(p)for p in tm),table_stages=rows,products=target,C_products=own,final_strict=ts[-1]['strict'],prefix_runs_from_earliest=1,prefix_data_semantics_only=True,target_output_RAM_imported=False,successful_callee_services=0,hardware_completion_supplied=False,native_boot_admission=False,old_LAB_state_imported=False,stage_words=[dict(stage=label,words=t['instructions'],reused=t.get('cached_original_prefix',False))for label,t in zip(labels,ts)])
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--workspace-parent',type=Path,default=WORKSPACE_PARENT);p.add_argument('--layout-parent',type=Path,default=LAYOUT_PARENT);p.add_argument('--inventory-parent',type=Path,default=Path('../../sptm-boot-inventory-composed'));p.add_argument('--tables-parent',type=Path,default=Path('../../sptm-boot-tables'));p.add_argument('--tables',action='store_true');p.add_argument('--output',type=Path);p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args()
 if a.tables:return tables_main(a)
 out=a.output or Path('../../sptm-boot-inventory-composed');out.mkdir(parents=True,exist_ok=True)
 assert load(a.workspace_parent/'checks.json')['status']=='PASS_BOOTKC_RS_WORKSPACE','workspace prerequisite must pass first'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real BootKC-rs query/clear/publication and three883D4 invocations can replace completed inventory/workspace inputs before existing88770 root/pool/metadata production',expected='earliest countcold0/rowsA5/workspaceoutputsA5 -> target/C workspace -> descriptors3 -> actual root3000024000 and matching complete nonprivateRAM',reject='immutable/input overlap, CPU/word/fullread proof failure not handled by new original execution, PC-aware workspace/descriptor or finalRAM/products mismatch; target output imported to C',scope='explicit software scheduling ABI;88770 existing data-only C boundary, no prefix perPC/fullCPU equivalence claim',native_boot_admission=False,old_LAB_state_imported=False,successful_callee_services=0))
 _,_,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,prepare(a.firmware))
 c=load(ip)
 if not(out/'initial-output-removal.json').exists():save(out/'initial-output-removal.json',c['removed_completed_inputs'])
 ts=originals(c,a.firmware,out,a.workspace_parent,a.layout_parent)
 if a.targets_only:print([dict(words=t['instructions'],reused=t.get('cached_original_prefix',False),stop=hex(t['stop']))for t in ts]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';units=[HERE/name for name in('sptm_boot_workspace.c','sptm_debug_header.c','sptm_bzero.c','sptm_boot_descriptor.c')]+[HERE.parent/'sptm_startup_memory'/name for name in('boot_layout.c','allocator.c')]
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(p)for p in units],'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()))
 for symbol,module in [('vm_sptm_boot_workspace_reference',workspace),('vm_sptm_boot_descriptor_reference',desc)]:getattr(lib,symbol).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(module.Result)]
 lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(layout.Services),U,U,U,U,U,C.POINTER(layout.Result)]
 cp=co/'C-result.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c))
 result=compare(c,ts,load(cp),co);save(co/'checks.json',result);save(out/'checks.json',result);print(result)
if __name__=='__main__':main()
