"""Actual main layout frame consumes its own metadata, allocator and inventory."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,traceback
from pathlib import Path
import sptm_main_source_layout_check as main
import sptm_layout_inventory_check as inventory
import sptm_boot_workspace_relocated_check as cpu
from vnode_reference_check import U,load,save,compressed
from sptm_main_page_inventory import decode_root_record

top=main.top;fixups=main.fixups;workspace=inventory.first.workspace;allocate=inventory.first.allocate
Q=main.Q;SOURCE=Q/'sptm-main-source-layout';State=inventory.State

def fixture():
 c=copy.deepcopy(load(SOURCE/'input.json.gz'));B=fixups.base(c)
 c['helper_ranges'] += [[0x88a78,0x88f14],[0x87334,0x877a8],[0x89b90,0x89c08],[0x8c08c,0x8c154],[0x6dcbc,0x6dcd8],[0x6b9e0,0x6bb28]]
 c['helper_abi']['ret']=B+0x88f14
 c['software_dram_initial_resource']=dict(pattern=0xa5,metadata_record_bytes=16,inventory_pool2_pages=10,
  extent='own actual AVAILABLE beginning; rounded whole-RAM metadata bytes plus the bound88DE8 ten-page request',
  timing='after actual main layout prefix, before first88A78 consumer',
  origin='explicit software initial DRAM resource; not source-written memory or native observation')
 return c

def declare_dram(reader,c,write=None):
 products=main.cold.prior.descriptors.descriptor_products(c,reader.state()['overlays']);assert products['count']==22
 row=next(v for v in products['rows']if v['name']=='AVAILABLE');assert(row['kind'],row['flags'])==(0,0)
 def word(off):return int.from_bytes(reader.read(fixups.pa(c,off),8),'little')
 lo,hi=word(0x5bb40),word(0x5bb48);start=row['physical'];assert start==word(0xa51a8)==word(0x58278)
 spec=c['software_dram_initial_resource'];metadata=((((hi-lo)>>14)*spec['metadata_record_bytes'])+0x3fff)&~0x3fff
 size=metadata+(spec['inventory_pool2_pages']<<14);assert start+size<=row['end']
 try:reader.read(start,size)
 except fixups.Unbacked:pass
 else:raise AssertionError('initial DRAM resource unexpectedly already fully backed')
 data=bytes([spec['pattern']])*size
 (write or reader.write)(start,data)
 return dict(origin=spec['origin'],timing=spec['timing'],address=start,bytes=size,pattern=spec['pattern'],metadata_bytes=metadata,AVAILABLE=row,source_writes_claimed=False,native_observation=False)

def context(c,out):
 _,stages,_=main.tail.read_parent(main.OLD/'producer/prefix')
 t=load(SOURCE/'target.json.gz');assert not t['status']and t['stop']==fixups.base(c)+0x88a78
 parent=top.after(stages[-1],t)
 save(out/'predecessor.json',dict(status='PASS',source=str(SOURCE/'C-v1/checks.json'),own_original_target=str(SOURCE/'target.json.gz'),retired_current_scope_words=t['instructions'],guest_words_reexecuted=0,C_imports_saved_state=False))
 return stages,parent,t

def original(c,parent,t,out):
 resume=copy.deepcopy(t);reader=top.dtmain.LoaderBacking(c['plan'])
 try:
  for span in t['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
  resource=declare_dram(reader,c);resume['overlays']=reader.state()['overlays']
 finally:reader.close()
 save(out/'software-DRAM-original.json',resource)
 # Reuse the actual MMU/PAuth/DC-ZVA runner, with its original-only resume.
 # caller_frame is never applied to resumed machine registers.
 modules=(workspace,workspace.entry,workspace.live);previous=[(m,m.inspect)for m in modules];real=inspect
 class ScopedInspect:
  @staticmethod
  def getsource(fn):
   text=real.getsource(fn)
   if fn is fixups.original:text=text.replace('for _ in range(200000):','for _ in range(2000000):')
   return text
 try:
  for m,_ in previous:m.inspect=ScopedInspect
  return workspace.original(c,parent,out,resume=resume)
 finally:
  for m,old in previous:m.inspect=old

def build(out):return dict(workspace=workspace.build(out/'workspace'),allocate=allocate.build(out/'allocate'),inventory=inventory.build(out/'inventory'))

def reference(c,stages,out,*,continuation=None):
 libs=build(out/'consumers');serial=fixups.main.image.vr.pl.serial
 def run(ctx):
  B=fixups.base(c);p=ctx['post_layout_result'];s=ctx['post_layout_state'];assert not p.status and p.stop==B+0x88a78
  resource=declare_dram(ctx['reader'],c,ctx['domain'].write_physical)
  rows=ctx['workspace_accesses'];paths=ctx['workspace_translated'];events=ctx['workspace_events'];errors=ctx['workspace_errors'];strict=ctx['workspace_strict'];calls=ctx['workspace_calls']
  start=[len(v)for v in(rows,paths,events,errors,strict,calls)];bus=ctx['ctrr_bus'];invoke=ctx['ctrr_callbacks'][-1];snapshots=[]
  def checkpoint(scope,r,s):snapshots.append(dict(scope=scope,result=serial(r),state=serial(s),access_count=len(rows)-start[0],event_count=len(events)-start[2]))
  wr=workspace.Result();ws=workspace.State()
  libs['workspace'].vm_sptm_boot_layout_workspace_state_at_reference(C.byref(bus),B,B+0x88a78,C.byref(s),8,invoke,None,C.byref(wr),C.byref(ws));checkpoint('workspace',wr,ws);r=wr;state=ws
  if not r.status:
   assert r.stop==B+0x88d1c and list(ws.x[:3])==[2,1,0]
   # The real88D1C BL writes LR; all other registers/SP come from workspace.
   x=(U*31)(*ws.x);x[30]=B+0x88d20;ar=allocate.Result();ast=allocate.State()
   libs['allocate'].vm_sptm_boot_allocate_state_at_reference(C.byref(bus),B,B+0x87334,x,ws.sp,B+0x88d20,8,invoke,None,C.byref(ar),C.byref(ast));checkpoint('first-allocation',ar,ast);r=ar;state=ast
   if not r.status:
    assert r.returned and r.stop==B+0x88d20
    ir=inventory.Result();ist=State()
    libs['inventory'].vm_sptm_boot_layout_inventory_state_at_reference(C.byref(bus),B,B+0x88d20,C.byref(ast),8,invoke,None,C.byref(ir),C.byref(ist));checkpoint('inventory',ir,ist);r=ir;state=ist
  if r.status and len(strict)==start[4]:strict.append([r.status,r.stop,r.missing,r.width])
  data=copy.deepcopy(dict(scope='same-main-source-inventory',result=serial(r),final_state=serial(state),stages=snapshots,software_DRAM=resource,accesses=rows[start[0]:],translated_accesses=paths[start[1]:],architecture_events=events[start[2]:],errors=errors[start[3]:],strict=strict[start[4]:],calls=calls[start[5]:],overlays=ctx['reader'].state()['overlays'],standard_pauth_keys={n:ctx['domain'].cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()}))
  if continuation is not None:data['continuation']=continuation(dict(ctx,inventory_result=r,inventory_state=state))
  return data
 return main.reference(c,stages,out/'main-lineage',continuation=run)

def composed(g):
 prefix=main.composed(g);last=prefix['continuation'];own=copy.deepcopy(last)
 for k in('accesses','translated_accesses','architecture_events','errors','strict','calls'):own[k]=prefix[k]+last[k]
 return own

def compare(c,t,g,out,*,inventory_only=False):
 own=g['continuation'] if inventory_only else composed(g)
 r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for k in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  a,z=t[k],own[k]
  if a!=z:
   errors.append(k)
   if isinstance(a,list)and k!='overlays':
    j=next((j for j,(x,y)in enumerate(zip(a,z))if x!=y),min(len(a),len(z)));diff[k]=dict(index=j,counts=[len(a),len(z)],original=a[max(0,j-2):j+3],C=z[max(0,j-2):j+3])
   else:diff[k]='different'
 if(t['status'],t['stop'],[v[:4]for v in t['strict']])!=(r['status'],r['stop'],[v[:4]for v in own['strict']]):errors.append('strict/status')
 if t['pending']or own['calls']:errors.append('pending/service')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
 if bad:errors.append('known GPR '+str(bad))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if load(out.parent/'software-DRAM-original.json')!=own['software_DRAM']:errors.append('own software DRAM declaration')
 products=main.cold.prior.descriptors.descriptor_products(c,own['overlays'])
 if products['count']!=22:errors.append('actual22 descriptors')
 if not r['status']and(r['stop']!=fixups.base(c)+0x88f14 or r['allocation_calls']!=3 or r['freelist_nodes']!=254 or r['cleared_records']!=10):errors.append('inventory products')
 row=dict(status='FAIL'if errors else('PASS_SAME_MAIN_SOURCE_INVENTORY'if not r['status']else'PASS_SAME_MAIN_SOURCE_INVENTORY_STRICT'),errors=errors,new_original_words=t['newly_executed_words'],reused_current_scope_words=t['reused_current_scope_words'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(16,17,18,19)for e in t['architecture_events']),DC_ZVA=sum(e['kind']=='dc_zva'for e in t['architecture_events']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),stages=own['stages'],software_DRAM=own['software_DRAM'],actual_descriptors=products['count'],same_Bus=True,actual_main_caller=True,outer_layout_frame_active=not r.get('returned',False),old_passed_guest_words_executed=0,target_state_imported_into_C=False,native_boot_admission=False)
 if not r['status']:
  reader=top.dtmain.LoaderBacking(c['plan'])
  try:
   for span in own['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
   word=lambda off:int.from_bytes(reader.read(fixups.pa(c,off),8),'little')
   root=word(0x5bb30);meta=word(0x594e0)+((root-word(0x5bb40))>>14)*16
   physical,path=fixups.mmu.tables.walk(reader,g['architecture']['registers']['ttbr1_el1'],meta);record=reader.read(physical,16)
   row['products']={k:hex(r[k])for k in('sparse','root','second_root','pool2_begin','pool2_end')}
   row['root_metadata'] = decode_root_record(record, meta, physical, path)
   if(root,record[2],record[9],record[10])!=(r['root'],8,2,0):errors.append('actual root metadata products')
  finally:reader.close()
 if errors:row['status']='FAIL'
 save(out/'difference.json',dict(difference=diff,final_state=s,**row));save(out/'descriptor-products.json',products);return row

def main_cli():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--output',type=Path,default=Q/'sptm-main-source-inventory');a.add_argument('--reference-name',default='C-v1');a.add_argument('--targets-only',action='store_true');args=a.parse_args();out=args.output;assert out.is_dir(),'G-backed output required';c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='same-main22 descriptor layout consumes own BootKC-rs bounds and source AVAILABLE, then produces metadata, first allocation and root inventory',expected='real88A78..88F14 or first strict dependency with all ordered VA-PA/privateRAM/PAuth/knownCPU equal; raw initial DRAM is declared before first consumer from own AVAILABLE',reject='import functionABI inventory, reset caller registers/query globals, finished metadata/root patched into checkpoint, source/native-write claim for software DRAM',native_boot_admission=False))
 try:
  stages,parent,checkpoint=context(c,out);tp=out/'target.json.gz'
  if not tp.exists():compressed(tp,original(c,parent,checkpoint,out))
  t=load(tp);print(dict(new_words=t['newly_executed_words'],reused=t['reused_current_scope_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
  if args.targets_only:return
  co=out/args.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
  if not cp.exists():compressed(cp,reference(c,stages,co))
  g=load(cp);prefix=co/'main-prefix';prefix.mkdir(exist_ok=True);pr=main.compare(c,load(SOURCE/'target.json.gz'),g,prefix)
  row=compare(c,t,g,co);row['main_predecessor_check']=dict(status=pr['status'],errors=pr['errors'])
  if pr['errors']:row['errors'].append('same-main predecessor');row['status']='FAIL'
  save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
 except BaseException:save(out/'failure.json',dict(status='FAIL',traceback=traceback.format_exc()));raise

if __name__=='__main__':main_cli()
