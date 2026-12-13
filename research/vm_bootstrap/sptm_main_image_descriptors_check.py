"""Actual main range -> image/optional/runtime descriptors on explicit raw inputs.

The unchanged source21 case retains its missing-Aux boundary. This new case
declares disabled Aux, an allocation-sized TrustCache pair and the software
writer's BootArgs slot before either original or C ADT publication.
"""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_main_workspace_check as mainws
import sptm_main_entropy_tail_check as tail
import sptm_boot_range_order_relocated_check as ranges
import sptm_memmove_relocated_check as live
from vnode_reference_check import U,Bus,Invoke,load,save,compressed

Q=tail.Q;HERE=tail.HERE;M=(1<<64)-1
class RangeState(C.Structure):
 _fields_=[('x',U*31)]+[(k,U)for k in ('sp','pc','known_mask')]
class ImageState(C.Structure):
 _fields_=[('x',U*31)]+[(k,U)for k in ('defined_mask','sp','nzcv','signed_lr')]+[('nzcv_known',C.c_uint)]
class BlobState(C.Structure):
 _fields_=[('x',U*31)]+[(k,U)for k in ('known_mask','sp','nzcv')]+[('sp_known',C.c_uint),('nzcv_known',C.c_uint)]

def fixture():
 c=mainws.composed_fixture();mm=c['plan']['memory_map'];row=next(r for r in c['plan']['rows']if r['name']=='TrustCache')
 controls={'AuxKC-ro':(M,M),'AuxKC-rx':(M,M),'TrustCache':(mm['TrustCache'][0],row['allocation']),'BootArgs':(c['bootargs_address'],0x4000)}
 for name,pair in controls.items():c['publication']['edits'].append(dict(path='/chosen/memory-map',key=name,data=struct.pack('<QQ',*pair).hex()))
 b=tail.fixups.base(c)
 c.update(name='explicit-raw-map-main-descriptors',raw_map_controls={name:list(pair)for name,pair in controls.items()},
  raw_map_control_origin='explicit software caller inputs before original/C whole-ADT publication; source21 plan unchanged, TrustCache padding bytes remain unknown; BootArgs points to own software writer reservation',
  range_abi=dict(entry=b+0x73914,ret=b+0x73b4c,x={}),range_blocks=[],native_boot_admission=False)
 c['helper_ranges']+= [[0x73914,0x74d38],[0x74aa0,0x74b00],[0x7513c,0x75198],[0x883d4,0x884c8]]
 return c

def replay(c,parent,t,out,label):
 for key in ('x','sp','pc','q'):assert parent['frame'][key]==t['initial_frame'][key],(label,key)
 assert parent['frame']['nzcv']>>28==t['initial_frame']['nzcv']
 own,reads=tail.entropy.replay(c,parent,t);own=tail.entropy.frame_after(own,t)
 save(out/(label+'-read-proof.json'),dict(status='PASS',original_words=t['instructions'],ordered_reads=reads,all_CPU_inputs_equal=True,guest_words_reexecuted=0))
 return own

def descriptor_original(c,parent,out):
 text=inspect.getsource(tail.dtmain.original).replace('boundary=base(c)+0x73698','boundary=base(c)+0x74d38')
 patches=[('reused=len(trace)','reused=len(trace);seams={}'),
  ('  if pc==boundary:break',"  if pc in (base(c)+0x74664,base(c)+0x74a6c):seams[str(pc)]=frame()\n  if pc==boundary:break"),
  ('result=dict(helper_return=helper_return,status=','result=dict(seams=seams,helper_return=helper_return,status=')]
 marker=' ns=dict(vars(fixups));';assert marker in text
 patch=''.join(' assert '+repr(a)+' in text\n text=text.replace('+repr(a)+','+repr(b)+')\n'for a,b in patches)
 text=text.replace(marker,patch+marker);ns=dict(vars(tail.dtmain));ns['bind']=live.bind
 exec(compile(text,__file__+':actual-descriptors','exec'),ns)
 return ns['original'](c,parent,out)

def prepare(c,out):
 out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='raw disabledAux/allocation-sizedTrustCache and known softwareBootArgs pair let actual main range checks produce the image/optional/runtime descriptor entry',expected='controls are committed only by whole raw source/C ADT publishers; actual main workspace and complete range loop produce their own callee-saved state, no register/query-global handoff overrides',reject='source21 plan mutated, guessed native input or TrustCache padding filled, skipped validation, completed descriptor or targetFrame imported into C',native_boot_admission=False))
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 full,stages,parent,tt=mainws.main_parent(c,out/'producer')
 wp=out/'workspace-target.json.gz'
 if not wp.exists():compressed(wp,mainws.original_main(full,parent,out))
 wt=load(wp);assert not wt['status']and wt['stop']==tail.fixups.base(c)+0x73914
 parent=replay(full,parent,wt,out,'workspace')
 rp=out/'range-target.json.gz'
 if not rp.exists():compressed(rp,ranges.original(full,parent,out))
 rt=load(rp);assert not rt['status']and rt['stop']==tail.fixups.base(c)+0x73b4c,rt['strict']
 parent=replay(full,parent,rt,out,'range')
 tp=out/'target.json.gz'
 if not tp.exists():
  _,_,source=live.bind(full);save(out/'source.json',source);compressed(tp,descriptor_original(full,parent,out))
 t=load(tp);print(dict(scope=c['name'],descriptor_words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 return full,stages,tt,wt,rt,t

def build(out):
 import sptm_boot_image_descriptors_check as image
 import sptm_optional_blobs_check as optional
 import sptm_boot_runtime_blobs_check as runtime
 out.mkdir(parents=True,exist_ok=True)
 units=[HERE/name for name in ('sptm_boot_range_order.c','sptm_boot_image_descriptors.c','sptm_boot_descriptor.c','sptm_optional_blobs.c','sptm_boot_runtime_blobs.c','sptm_debug_header.c')]
 for p in units+[p.with_suffix('.h')for p in units]:
  dest=out/p.name
  if not dest.exists():dest.write_bytes(p.read_bytes())
  assert dest.read_bytes()==p.read_bytes(),'changed C needs a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));common=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p]
 lib.vm_sptm_boot_range_order_state_at_reference.argtypes=common[:4]+[U]+common[4:]+[C.POINTER(RangeState),C.POINTER(ranges.Result)]
 lib.vm_sptm_boot_image_descriptors_state_at_reference.argtypes=common+[C.POINTER(image.Result),C.POINTER(ImageState)]
 lib.vm_sptm_optional_blobs_state_at_reference.argtypes=common+[C.POINTER(optional.Result),C.POINTER(BlobState)]
 lib.vm_sptm_boot_runtime_blobs_state_at_reference.argtypes=common+[C.POINTER(runtime.Result),C.POINTER(BlobState)]
 return lib,image.Result,optional.Result,runtime.Result

def reference(c,stages,out,*,continuation=None):
 lib,ImageResult,OptionalResult,RuntimeResult=build(out/'combined')
 serial=tail.fixups.main.image.vr.pl.serial
 def run(ctx):
  b=tail.fixups.base(c);state=ctx['workspace_state'];reader=ctx['reader'];domain=ctx['domain']
  assert not ctx['workspace_result'].status and state.pc==b+0x73914
  preserved=sum(1<<j for j in range(19,30));assert state.known_mask&preserved==preserved
  assert not c['range_abi']['x']and not c['range_blocks']
  rows=ctx['workspace_accesses'];paths=ctx['workspace_translated'];events=ctx['workspace_events'];errors=ctx['workspace_errors'];strict=ctx['workspace_strict'];calls=ctx['workspace_calls'];bus=ctx['workspace_bus'];invoke=ctx['workspace_callbacks'][-1]
  assert not errors and not strict and not calls
  def mark():return [len(x)for x in (rows,paths,events,errors,strict,calls)]
  def snapshot(start,r,**extra):
   if r.status and len(strict)==start[4]:strict.append([r.status,r.stop,r.missing,r.width])
   return copy.deepcopy(dict(result=serial(r),accesses=rows[start[0]:],translated_accesses=paths[start[1]:],architecture_events=events[start[2]:],errors=errors[start[3]:],strict=strict[start[4]:],calls=calls[start[5]:],overlays=reader.state()['overlays'],standard_pauth_keys={n:domain.cpu.cpr_read(*enc)for n,enc in tail.fixups.mmu.prior.KEY_ENCODINGS.items()},**extra))
  start=mark();rr=ranges.Result();rs=RangeState()
  lib.vm_sptm_boot_range_order_state_at_reference(C.byref(bus),b,state.pc,state.x,state.known_mask,state.sp,b+0x73b4c,8,invoke,None,C.byref(rs),C.byref(rr))
  rangestate=snapshot(start,rr,state=serial(rs));assert not rr.status and rs.pc==b+0x73b4c
  assert rs.known_mask&preserved==preserved
  start=mark();seams={};ir=ImageResult();ist=ImageState();orr=OptionalResult();ost=BlobState();rtr=RuntimeResult();rst=BlobState()
  lib.vm_sptm_boot_image_descriptors_state_at_reference(C.byref(bus),b,rs.pc,rs.x,rs.sp,b+0x74664,8,invoke,None,C.byref(ir),C.byref(ist))
  phase='image';r=ir
  if not ir.status:
   assert ir.stop==b+0x74664 and ist.defined_mask&preserved==preserved
   seams[str(ir.stop)]=dict(x=list(ist.x),known_mask=ist.defined_mask,sp=ist.sp,nzcv=ist.nzcv,nzcv_known=ist.nzcv_known)
   lib.vm_sptm_optional_blobs_state_at_reference(C.byref(bus),b,ir.stop,ist.x,ist.sp,b+0x74a6c,8,invoke,None,C.byref(orr),C.byref(ost));phase='optional';r=orr
   if not orr.status:
    assert orr.stop==b+0x74a6c and ost.sp_known and ost.known_mask&preserved==preserved
    seams[str(orr.stop)]=dict(x=list(ost.x),known_mask=ost.known_mask,sp=ost.sp,nzcv=ost.nzcv,nzcv_known=ost.nzcv_known)
    lib.vm_sptm_boot_runtime_blobs_state_at_reference(C.byref(bus),b,orr.stop,ost.x,ost.sp,b+0x74d38,8,invoke,None,C.byref(rtr),C.byref(rst));phase='runtime';r=rtr
  data=dict(scope='same-main-image-optional-runtime',range=rangestate,**snapshot(start,r,phase=phase,seams=seams,image=serial(ir),optional=serial(orr),runtime=serial(rtr),final_state=serial(rst)),C_imports_target_RAM_or_Frame=False,native_boot_admission=False)
  if continuation is not None:
   data['continuation']=continuation(dict(ctx,descriptor_result=r,descriptor_state=rst))
  return data
 return mainws.composed_reference(c,stages,out/'main-lineage',continuation=run)

def find(g):
 while isinstance(g,dict):
  if g.get('scope')=='same-main-image-optional-runtime':return g
  g=g.get('continuation')
 raise AssertionError('missing descriptor continuation')

def descriptor_products(c,overlays):
 """Decode the actually published40-byte records for later consumers.

 This is a read-only state export. The unassigned bytes are retained in raw,
 without inventing fields for them. Image/blob contents are not consulted.
 """
 r=tail.dtmain.LoaderBacking(c['plan']);b=tail.fixups.base(c)
 try:
  for s in overlays:r.write(s['address'],bytes.fromhex(s['data']))
  count=struct.unpack('<I',r.read(tail.fixups.pa(c,0xa5410),4))[0];assert count<=40
  rows=[]
  for i in range(count):
   raw=r.read(tail.fixups.pa(c,0xa5418+i*40),40);name=struct.unpack_from('<Q',raw,0)[0];text=bytearray()
   for j in range(128):
    ch=r.read(tail.fixups.pa(c,name-b+j),1)
    if ch==b'\0':break
    text.extend(ch)
   else:raise ValueError('unterminated descriptor name')
   pa=struct.unpack_from('<Q',raw,16)[0];pages=struct.unpack_from('<I',raw,32)[0]
   rows.append(dict(index=i,name=text.decode('ascii'),name_pointer=name,kind=raw[8],physical=pa,pages=pages,end=pa+(pages<<14),flags=raw[36],raw=raw.hex()))
  return dict(count=count,record_bytes=40,page_shift=14,rows=rows,native_boot_admission=False)
 finally:r.close()

def compare(c,t,g,out):
 own=find(g);errors=list(own['errors']);diff={};r=own['result']
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if isinstance(t[key],list)and key!='overlays':
    x,y=t[key],own[key];j=next((j for j,(a,b)in enumerate(zip(x,y))if a!=b),min(len(x),len(y)));diff[key]=dict(index=j,original=x[max(0,j-2):j+5],C=y[max(0,j-2):j+5],counts=[len(x),len(y)])
   else:diff[key]='different'
 if([v[:4]for v in t['strict']],t['status'],t['stop'])!=([v[:4]for v in own['strict']],r['status'],r['stop']):errors.append('strict/stop')
 if not t['status']:
  for pc,s in own['seams'].items():
   f=t['seams'][pc];bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
   if bad or s['sp']!=f['sp']or s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('seam defined state '+hex(int(pc))+' '+str(bad))
  s=own['final_state'];f=t['frame'];bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
  if bad or not s['sp_known']or s['sp']!=f['sp']or s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('final defined state '+str(bad))
  if own['calls']or t['pending']:errors.append('unexpected callee')
  if own['image']['appended']!=19 or own['optional']['appended']!=0 or own['runtime']['appended']!=1 or own['runtime']['count']!=20:errors.append('descriptor products')
 result=dict(status='FAIL'if errors else'PASS_SAME_MAIN_IMAGE_OPTIONAL_RUNTIME',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),all_mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),stop=hex(t['stop']),image=own['image'],optional=own['optional'],runtime=own['runtime'],seam_known_GPRs={hex(int(pc)):[j for j in range(31)if s['known_mask']>>j&1]for pc,s in own['seams'].items()},raw_map_controls=c['raw_map_controls'],old_guest_scopes_reexecuted=0,native_boot_admission=False)
 if t.get('reused_current_scope_words',0):
  result['new_original_words']=t['newly_executed_words']
  result['reused_original_words']=t['reused_current_scope_words']
 save(out/'difference.json',dict(errors=errors,difference=diff));save(out/'checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-image-descriptors');p.add_argument('--reference-name',default='C-v1');p.add_argument('--prepare-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir()
 c=fixture();full,stages,tt,wt,rt,t=prepare(c,out)
 if a.prepare_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 g=load(cp)
 # Match changed raw-input ancestor snapshots from this one independent C run.
 newprefix=out/'producer/prefix'
 for leaf in ('DT-check','entropy-check','tail-check','workspace-check'):(co/leaf).mkdir(exist_ok=True)
 dr=tail.dtmain.compare(c,load(newprefix/'new-tree-prefix/DT-target.json.gz'),g,co/'DT-check');assert not dr['errors'],dr
 er=tail.entropy.compare(c,load(newprefix/'first-entropy-target.json.gz'),g,co/'entropy-check');assert not er['errors'],er
 tr=tail.compare(c,tt,g,co/'tail-check');assert not tr['errors'],tr
 wr=mainws.composed_compare(c,wt,g,co/'workspace-check');assert not wr['errors'],wr
 own=find(g);rg=own['range'];rr=rg['result'];diff=[]
 for k in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if rt[k]!=rg[k]:diff.append(k)
 s=rg['state'];f=rt['frame'];bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
 if bad or(s['sp'],s['pc'])!=(f['sp'],f['pc']):diff.append('range defined state '+str(bad))
 if rr['status']or rr['stop']!=rt['stop']:diff.append('range completion')
 save(co/'range-checks.json',dict(status='FAIL'if diff else'PASS',errors=diff,words=rt['instructions']));assert not diff,diff
 result=compare(c,t,g,co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result
 save(co/'descriptor-products.json',descriptor_products(c,find(g)['overlays']))

if __name__=='__main__':main()
