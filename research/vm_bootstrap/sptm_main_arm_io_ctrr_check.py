"""One actual main recipient: new raw arm-io tree -> descriptors -> CTRR."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct
from pathlib import Path
import sptm_main_image_descriptors_check as descriptors
import sptm_boot_arm_io_relocated_check as arm
import sptm_boot_ctrr_relocated_check as ctrr
from secure_dt_check import encode_node
from sptm_loader_backing import LoaderBacking
from vnode_reference_check import U,Bus,Action,load,save,compressed

tail=descriptors.tail;fixups=tail.fixups;Q=tail.Q

def fixture():
 c=descriptors.fixture();source=Path('../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload')
 from research.sptm_startup_memory.device_tree import project_template
 _,_,nodes=project_template(source.read_bytes());compatible=nodes['/device-tree/arm-io']['compatible']
 assert compatible==b'arm-io,t8132\0'
 raw=bytearray.fromhex(c['publication']['tree_raw']);properties,children=struct.unpack_from('<II',raw)
 assert properties and children==2
 # The existing plain root is retained byte-for-byte apart from nChildren.
 # The appended raw analysis node uses the target template's actual string.
 struct.pack_into('<I',raw,4,children+1)
 raw+=encode_node({'name':b'arm-io\0','compatible':compatible})
 c['publication']['tree_raw']=raw.hex()
 c.update(name='same-main-source21-T8132-arm-io-ctrr',raw_arm_io_input=dict(
  source=str(source),node='/device-tree/arm-io',compatible=compatible.hex(),root_children_before=children,root_children_after=children+1,
  origin='explicit raw software node appended before original and independent C whole-ADT publication; source21 plan unchanged'),
  community_model=None,maintenance_domain=None,native_protection_bank='unknown')
 c['helper_ranges'] += [[0x74d38,0x74efc],[0x75130,0x7513c],[0x6bf10,0x6c030],[0x6dca4,0x6dcac],[0x76524,0x768b4]]
 return c

def replay(c,parent,t,out,label):
 """Original-only CPU/fetch/read proof; no saved state enters C."""
 for k in('x','sp','pc','q'):assert parent['frame'][k]==t['initial_frame'][k],(label,k)
 assert parent['frame']['nzcv']>>28==t['initial_frame']['nzcv']
 assert parent['frame']['standard_pauth_keys']==t['standard_pauth_keys']
 words,_,_=tail.bind(c);extra,_,_=descriptors.live.bind(c);words.update(extra)
 reader=LoaderBacking(c['plan']);reads=0
 try:
  for b in parent['overlays']:reader.write(b['address'],bytes.fromhex(b['data']))
  regs=parent['architecture']['registers']
  for f in t['fetches']:
   pc=f['pc'];pa,path=fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if pc>>63 else'ttbr0_el1'],pc)
   assert(pa,path)==(f['physical'],f['path']);assert reader.read(pa,4)==words[pc]==bytes.fromhex(f['word'])
  assert len(t['accesses'])==len(t['translated_accesses'])
  for (mode,pc,va,n,data),f in zip(t['accesses'],t['translated_accesses']):
   pa,path=fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if va>>63 else'ttbr0_el1'],va)
   assert(pa,path)==(f['PA'],f['path']);raw=bytes.fromhex(data)
   if mode=='r':assert reader.read(pa,n)==raw,(label,hex(pc),hex(va));reads+=1
   else:reader.write(pa,raw)
  assert reader.state()['overlays']==t['overlays'];own=copy.deepcopy(parent);own['overlays']=reader.state()['overlays']
 finally:reader.close()
 own=tail.entropy.frame_after(own,t)
 save(out/(label+'-read-proof.json'),dict(status='PASS',words=t['instructions'],fetches=len(t['fetches']),ordered_reads=reads,all_initial_CPU_equal=True,all_VA_PA_paths_equal=True,all_RAM_equal=True,guest_words_reexecuted=0))
 return own

def prepare(c,out):
 full,stages,tt,wt,rt,it=descriptors.prepare(c,out/'lineage')
 assert not it['status']and it['stop']==fixups.base(c)+0x74d38
 _,_,parent=tail.read_parent(out/'lineage/producer/prefix')
 for label,t in [('tail',tt),('workspace',wt),('range',rt),('descriptors',it)]:parent=replay(full,parent,t,out,label)
 return full,stages,parent,(tt,wt,rt,it)

def original(c,parent,out):
 text=inspect.getsource(tail.dtmain.original).replace('boundary=base(c)+0x73698','boundary=base(c)+0x74efc')
 patches=[
  ('reused=len(trace)','reused=len(trace);seams={}'),
  ("initial=copy.deepcopy(resume['initial_frame'])if resume else frame();", "vendor=make_vendor(c,w,d)\n initial=copy.deepcopy(resume['initial_frame'])if resume else frame();"),
  ('  if pc==boundary:break',"  if pc==base(c)+0x74db0:seams[str(pc)]=frame()\n  if pc==boundary:break"),
  ('  try:u.emu_start(pc,0,count=1)',"""  if op in('msr','isb','dsb','tlbi'):
   word=int.from_bytes(w[pc],'little');args=d[pc][1];source=args.split(',')[-1].strip()if op=='msr'else''
   operand=(0 if source=='xzr'else u.reg_read(rid(int(source[1:]))))if op=='msr'else word
   kind=13 if op=='msr'else 14 if op=='tlbi'else 11
   code(u,pc,4,None);known,_,ev=vendor.call(kind,pc,operand);events.append(ev)
   if not known:strict.append([3,pc,word,0]);break
   u.reg_write(A.UC_ARM64_REG_PC,pc+4);trace.append(pc);continue
  try:u.emu_start(pc,0,count=1)"""),
  ('result=dict(helper_return=helper_return,status=','result=dict(seams=seams,architecture_bank=vendor.state(),helper_return=helper_return,status='),
  ('reader.close();return result','vendor.close();reader.close();return result')]
 marker=' ns=dict(vars(fixups));';assert marker in text
 patch=''.join(' assert '+repr(a)+' in text\n text=text.replace('+repr(a)+','+repr(b)+')\n'for a,b in patches)
 text=text.replace(marker,patch+marker).replace("ns['bind']=bind;exec", "ns['bind']=bind;ns['make_vendor']=make_vendor;exec")
 ns=dict(vars(tail.dtmain),bind=descriptors.live.bind,make_vendor=ctrr.vendor_domain)
 exec(compile(text,__file__+':actual-main-arm-io-ctrr','exec'),ns)
 return ns['original'](c,parent,out)

def reference(c,stages,out,*,vendor_factory=None,continuation=None):
 alib=arm.build(out/'arm-io');clib=ctrr.build(out/'ctrr');serial=fixups.main.image.vr.pl.serial
 def run(ctx):
  b=fixups.base(c);p=ctx['descriptor_result'];entry=ctx['descriptor_state'];assert not p.status and p.stop==b+0x74d38 and entry.sp_known
  preserved=sum(1<<j for j in range(19,30));assert entry.known_mask&preserved==preserved
  rows=ctx['workspace_accesses'];paths=ctx['workspace_translated'];events=ctx['workspace_events'];errors=ctx['workspace_errors'];strict=ctx['workspace_strict'];calls=ctx['workspace_calls']
  start=[len(v)for v in(rows,paths,events,errors,strict,calls)];bus=ctx['workspace_bus'];callbacks=ctx['workspace_callbacks'];invoke=callbacks[-1]
  r=arm.Result();s=arm.State()
  alib.vm_sptm_boot_arm_io_state_at_reference(C.byref(bus),b,p.stop,entry.x,entry.sp,b+0x74db0,8,invoke,None,C.byref(r),C.byref(s))
  aresult=serial(r);astate=serial(s);seam=None;v=None;cr=ctrr.Result();cs=ctrr.State();stage='arm-io'
  if not r.status:
   assert r.stop==b+0x74db0 and s.defined_mask&preserved==preserved
   seam=dict(x=list(s.x),known_mask=s.defined_mask,sp=s.sp,nzcv=s.nzcv,nzcv_known=s.nzcv_known)
   w,d,_=descriptors.live.bind(c);v=ctrr.vendor_domain(c,w,d)if vendor_factory is None else vendor_factory(ctx,c,w,d);read,write,parent_action,invoke=callbacks
   @Action
   def action(_,kind,pc,operand,outp):
    if kind not in(11,13,14):return parent_action(None,kind,pc,operand,outp)
    known,value,ev=v.call(kind,pc,operand);events.append(ev)
    if known:outp[0]=value
    else:strict.append([3,pc,ev['word'],0])
    return int(known)
   cbus=Bus(None,read,read,write,action)
   clib.vm_sptm_boot_ctrr_state_at_reference(C.byref(cbus),b,r.stop,s.x,s.sp,b+0x74efc,8,invoke,None,C.byref(cr),C.byref(cs));r=cr;stage='ctrr'
  if r.status and len(strict)==start[4]:strict.append([r.status,r.stop,r.missing,r.width])
  data=copy.deepcopy(dict(scope='same-main-arm-io-ctrr',stage=stage,result=serial(r),arm_io=aresult,arm_io_state=astate,ctrr=serial(cr),ctrr_state=serial(cs),entry_state=serial(entry),arm_io_seam=seam,
   accesses=rows[start[0]:],translated_accesses=paths[start[1]:],architecture_events=events[start[2]:],errors=errors[start[3]:],strict=strict[start[4]:],calls=calls[start[5]:],
   overlays=ctx['reader'].state()['overlays'],standard_pauth_keys={n:ctx['domain'].cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},architecture_bank=v.state()if v else None,
   actual_main_caller_continuity=True,C_imports_target_RAM_or_Frame=False,raw_register_overrides=0,query_global_overrides=0,CTRR_bound_inputs_added=0,native_boot_admission=False))
  if continuation is not None:
   data['continuation']=continuation(dict(ctx,ctrr_bus=cbus if v else bus,ctrr_result=r,ctrr_state=cs,ctrr_vendor=v,ctrr_callbacks=(read,write,action,invoke)if v else callbacks))
  if v:v.close()
  return data
 return descriptors.reference(c,stages,out/'main-lineage',continuation=run)

def find(g):
 while isinstance(g,dict):
  if g.get('scope')=='same-main-arm-io-ctrr':return g
  g=g.get('continuation')
 raise AssertionError('missing arm-io/CTRR continuation')

def compare(c,t,g,out):
 own=find(g);r=own['result'];errors=list(own['errors']);diff={}
 for k in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys','architecture_bank'):
  if t[k]!=own[k]:
   errors.append(k)
   if isinstance(t[k],list)and k!='overlays':
    a,z=t[k],own[k];j=next((j for j,(x,y)in enumerate(zip(a,z))if x!=y),min(len(a),len(z)));diff[k]=dict(index=j,original=a[max(0,j-2):j+4],C=z[max(0,j-2):j+4],counts=[len(a),len(z)])
   else:diff[k]='different'
 if([a[:4]for a in t['strict']],t['status'],t['stop'])!=([a[:4]for a in own['strict']],r['status'],r['stop']):errors.append('strict/stop')
 p,q=t['pending'],own['calls']
 if len(p)!=len(q):errors.append('pending count')
 for a,z in zip(p,q):
  if any(a[k]!=z[k]for k in('pc','target','return_pc'))or any(z['defined_argument_mask']>>j&1 and a['arguments'][j]!=z['arguments'][j]for j in range(8)):errors.append('pending args')
 def statecheck(s,f,key,sp_known=True):
  bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
  if bad or not sp_known or s['sp']!=f['sp']or s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append(key+' '+str(bad))
 statecheck(own['entry_state'],t['initial_frame'],'entry state',own['entry_state']['sp_known'])
 if own['arm_io_seam']:statecheck(own['arm_io_seam'],t['seams'][str(fixups.base(c)+0x74db0)],'actual arm-io/CTRR seam')
 if not own['arm_io']['status']and own['arm_io']['flag']!=0:errors.append('original T8132 flag')
 s=own['ctrr_state']
 if s['known_mask']:statecheck(s,t['strict_before_frame']if t['status']in(1,2)else t['frame'],'final known CTRR state',s['sp_known'])
 result=dict(status='FAIL'if errors else'PASS_SAME_MAIN_ARM_IO_CTRR',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18,19)for e in t['architecture_events']),all_mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),
  stop=hex(t['stop']),strict=t['strict'],pending=p,arm_io_flag=own['arm_io']['flag'],ctrr_queries=own['ctrr']['queries'],ctrr_producer_entered=own['ctrr']['producer_entered'],ctrr_fields_written=own['ctrr']['fields_written'],
  actual_main_caller_continuity=True,raw_register_overrides=0,query_global_overrides=0,CTRR_bound_inputs_added=0,old_guest_scopes_reexecuted=0,native_protection_bank='unknown',native_boot_admission=False)
 save(out/'difference.json',dict(errors=errors,difference=diff));save(out/'checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-arm-io-ctrr');p.add_argument('--reference-name',default='C-v1');p.add_argument('--prepare-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir()
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='a new plain raw root with source T8132 arm-io node lets actual main arm-io continue into CTRR without function ABI or bound-global overrides',expected='whole raw source/C ADT publication and all changed producers compute independently; T8132 flag0; first actual missing/containment/vendor boundary retained with all retired writes',reject='targetRAM/Frame to C, plan mutation, CTRR bound input invented, unknown vendor operation accepted, omitted private stack or mismatch',native_protection_bank='unknown'))
 c=fixture();full,stages,parent,produced=prepare(c,out);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(full,parent,out))
 t=load(tp);print(dict(scope='actual-arm-io-ctrr',words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.prepare_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 g=load(cp)
 # Each changed-input original producer is checked against this one C run.
 root=out/'lineage';newprefix=root/'producer/prefix';tt,wt,rt,it=produced
 checks=[]
 for name,fn in [('DT',lambda d:tail.dtmain.compare(c,load(newprefix/'new-tree-prefix/DT-target.json.gz'),g,d)),
  ('first-entropy',lambda d:tail.entropy.compare(c,load(newprefix/'first-entropy-target.json.gz'),g,d)),
  ('tail',lambda d:tail.compare(c,tt,g,d)),('workspace',lambda d:descriptors.mainws.composed_compare(c,wt,g,d)),('descriptors',lambda d:descriptors.compare(c,it,g,d))]:
  dest=co/(name+'-check');dest.mkdir(exist_ok=True);check=fn(dest);checks.append(dict(name=name,status=check['status'],errors=check['errors']));assert not check['errors'],check
 own=descriptors.find(g)['range'];s=own['state'];f=rt['frame'];bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
 errors=[k for k in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys')if rt[k]!=own[k]]
 if bad or(s['sp'],s['pc'])!=(f['sp'],f['pc']):errors.append('range known state '+str(bad))
 if own['result']['status']or own['result']['stop']!=rt['stop']:errors.append('range completion')
 save(co/'range-checks.json',dict(status='FAIL'if errors else'PASS',errors=errors,words=rt['instructions']));assert not errors,errors
 result=compare(c,t,g,co)
 result['new_producer_words']={name:load(path)['instructions']for name,path in [
  ('DT',newprefix/'new-tree-prefix/DT-target.json.gz'),('first_entropy',newprefix/'first-entropy-target.json.gz'),('tail',root/'producer/tail-target.json.gz'),('workspace',root/'workspace-target.json.gz'),('range',root/'range-target.json.gz'),('image_optional_runtime',root/'target.json.gz')]}
 result['all_new_original_words']=result['new_original_words']+sum(result['new_producer_words'].values());result['reused_original_ancestor_words']=24945+7289+245+35
 result['changed_input_producer_checks']=checks;save(co/'checks.json',result);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result
if __name__=='__main__':main()
