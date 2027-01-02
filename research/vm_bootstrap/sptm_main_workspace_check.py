"""Workspace continuation state, then the same-recipient main composition.

The ABI state experiment reuses the saved original workspace instructions.
Only independent C executes again to validate the newly exported GPR state.
"""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct
from pathlib import Path
import sptm_boot_workspace_relocated_check as workspace
from vnode_reference_check import U,Bus,Read,Write,Action,Invoke,load,save,compressed

HERE=workspace.HERE
Q=HERE.parents[3]

class State(C.Structure):
 _fields_=[('x',U*31)]+[(k,U)for k in ('sp','pc','known_mask')]

RANGES=[[0x736f4,0x7378c],[0x73870,0x73914],[0x72858,0x72924],
        [0x72440,0x72858],[0x6be10,0x6bef8],[0x6dc94,0x6dc9c],
        [0x6b9e0,0x6bb28],[0x6dcb4,0x6dcd8]]

def composed_fixture():
 import sptm_main_entropy_tail_check as tail
 c=tail.fixture('cl4-128')
 edits=[dict(path='/chosen/memory-map',key=name,data=struct.pack('<QQ',*pair).hex())
        for name,pair in c['plan']['memory_map'].items()]
 c['publication']['edits'].extend(edits)
 base=tail.fixups.base(c)
 c.update(name='main-source21-cl4-workspace',helper_abi=dict(entry=base+0x736f4,ret=base+0x73914,x={}),
          helper_blocks=[],helper_ranges=RANGES,helper_action_kinds={'retab':18},
          workspace_cpu_policy=copy.deepcopy(workspace.CPU),
          main_continuity_scope='actual736F4 parent PC/SP/GPR/SIMD kept; no helper ABI register overrides or query-global installation',
          native_boot_admission=False)
 return c

def main_parent(c,out):
 import sptm_main_entropy_tail_check as tail
 out.mkdir(parents=True,exist_ok=True)
 full,stages,parent=tail.prepare(c,out/'prefix')
 tp=out/'tail-target.json.gz'
 if not tp.exists():compressed(tp,tail.original(full,parent,out))
 t=load(tp);assert not t['status']and t['stop']==tail.fixups.base(c)+0x736f4
 own,reads=tail.entropy.replay(full,parent,t);own=tail.entropy.frame_after(own,t)
 assert own['frame']['pc']==c['helper_abi']['entry']
 save(out/'tail-read-proof.json',dict(status='PASS',original_words=t['instructions'],ordered_reads=reads,old_guest_scopes_reexecuted=0))
 return full,stages,own,t

def original_main(c,parent,out):
 """Actual main continuation; preserve the saved43-word adapter checkpoint.

 DT's established driver handles general indexed addresses. Extend only the
 already implemented explicit DC ZVA trace policy for the later workspace.
 """
 import sptm_main_entropy_tail_check as tail
 text=inspect.getsource(tail.dtmain.original).replace('boundary=base(c)+0x73698','boundary=base(c)+0x73914')
 patches=[
  ('strict=[];pending=[];invalid=[];before=None;beat=0','strict=[];pending=[];invalid=[];before=None;beat=0;zva_seen=set()'),
  ('   if operands:',"""   if inst.mnemonic=='dc':
    line=before['x'][3]&~63;line_pa,_=translate(line);assert line_pa<=a and a+n<=line_pa+64
    virtual=line+(a-line_pa)
   elif operands:"""),
  ("   else:data=(value&((1<<(8*n))-1)).to_bytes(n,'little');reader.write(a,data);mode='w'", """   else:
    data=(value&((1<<(8*n))-1)).to_bytes(n,'little')
    if inst.mnemonic=='dc':
     assert not any(data);reader.write(a,data)
     for j in range(n):
      if virtual+j not in zva_seen:
       zva_seen.add(virtual+j);accesses.append(['w',pc,virtual+j,1,'00']);translated.append(dict(mode='w',pc=pc,VA=virtual+j,PA=a+j,bytes=1,path=path))
     return
    reader.write(a,data);mode='w'"""),
  ('  try:u.emu_start(pc,0,count=1)',"""  if op=='dc':
   assert int.from_bytes(w[pc],'little')==0xd50b7423
   if c.get('workspace_cpu_policy')is None:strict.append([3,pc,0xd50b7423,0]);break
   assert c['workspace_cpu_policy']==dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
   assert u.cpr_read(3,3,0,0,7)==4 and u.reg_read(A.UC_ARM64_REG_PSTATE)>>2&3==1
   operand=u.reg_read(rid(3));aligned=operand&~63;zva_seen.clear();physical,_=translate(aligned);reader.read(physical,64)
   events.append(dict(kind='dc_zva',pc=pc,word=0xd50b7423,operand=operand,aligned=aligned,bytes=64))
  try:u.emu_start(pc,0,count=1)"""),
  ('if kind==uc.UC_MEM_READ_UNMAPPED:','if kind in(uc.UC_MEM_READ_UNMAPPED,uc.UC_MEM_WRITE_UNMAPPED):')]
 marker=' ns=dict(vars(fixups));'
 assert marker in text
 patch=''.join(' assert '+repr(a)+' in text\n text=text.replace('+repr(a)+','+repr(b)+')\n'for a,b in patches)
 text=text.replace(marker,patch+marker)
 ns=dict(vars(tail.dtmain));ns['bind']=workspace.bind;exec(compile(text,__file__+':actual-main','exec'),ns)
 checkpoint=out/'workspace-harness-failure.json.gz'
 resume=load(checkpoint)if checkpoint.exists()else None
 if resume:
  assert len(resume['trace'])==43 and resume['pc']==tail.fixups.base(c)+0x724cc
  if not(out/'adapter-correction.json').exists():save(out/'adapter-correction.json',dict(hypothesis='main path lookup uses general indexed LDRB, unlike the restricted workspace function-ABI adapter',expected='resume saved43 retired words at724CC with original ownRAM/keys/Frame; actualCPU PA still proven against generated tables',reject='43 retired words rerun, guessed address or original checkpoint into C',retired_words_reexecuted=0))
 return ns['original'](c,parent,out,resume=resume)

def composed_reference(c,stages,out,*,continuation=None):
 import sptm_main_entropy_tail_check as tail
 import sptm_main_asmb_check as asmb
 fixups=tail.fixups
 alib=asmb.build(out/'asmb');wlib=workspace.build(out/'workspace')
 wlib.vm_sptm_boot_workspace_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(State),C.POINTER(workspace.Result)]
 def run(ctx):
  p=ctx['tail_result'];base=fixups.base(c);reader=ctx['reader'];domain=ctx['domain']
  assert not p.status and p.stop==base+0x736f4
  assert all(p.defined_mask>>j&1 for j in range(19,30))
  words,decoded,_=workspace.bind(c);domain.main_words.update(words);domain.main_decoded.update(decoded)
  rows=[];translated=[];events=[];strict=[];errors=[];calls=[]
  h=dict(reader=reader,domain=domain,helper_accesses=rows,helper_translated=translated,
         helper_events=events,helper_strict=strict,helper_errors=errors)
  def translate(a,n):
   physical,path=fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
   if physical is None:raise fixups.Unbacked(a,n,'actual C-produced page-table entry missing')
   return physical,path
  @Read
  def read(_,pc,a,n,outp):
   physical=a
   try:physical,path=translate(a,n);data=reader.read(physical,n)
   except fixups.Unbacked as e:strict.append([1,pc,physical,n,str(e)]);return 0
   outp[0]=int.from_bytes(data,'little');rows.append(['r',pc,a,n,data.hex()]);translated.append(dict(mode='r',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
  @Write
  def write(_,pc,a,n,v):
   physical=a
   try:physical,path=translate(a,n);data=(v&((1<<(8*n))-1)).to_bytes(n,'little');domain.write_physical(physical,data)
   except fixups.Unbacked as e:strict.append([2,pc,physical,n,str(e)]);return 0
   except Exception as e:errors.append(repr(e));strict.append([2,pc,physical,n,str(e)]);return 0
   rows.append(['w',pc,a,n,data.hex()]);translated.append(dict(mode='w',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
  @Action
  def action(_,kind,pc,operand,outp):
   modifier=outp[0]
   try:
    if kind==10:return int(bool(workspace.mmu_extra_action(kind,pc,operand,outp,h)))
    if kind==17:outp[0]=domain.pac(kind,pc,operand,modifier);events.append(copy.deepcopy(domain.pac_events[-1]))
    elif kind in(18,19):
     assert decoded[pc][0]=='retab';u=domain.cpu;u.reg_write(fixups.rid(30),operand);u.reg_write(fixups.A.UC_ARM64_REG_SP,modifier);u.emu_start(pc,0,count=1);outp[0]=u.reg_read(fixups.A.UC_ARM64_REG_PC)
     events.append(dict(kind=18,pc=pc,word=int.from_bytes(words[pc],'little'),operand=operand,modifier=modifier,value=outp[0],execution='actual original Unicorn PAuth instruction'))
    else:raise ValueError('unknown main architecture action '+str(kind))
    return 1
   except Exception as e:errors.append(repr(e));strict.append([3,pc,int.from_bytes(words[pc],'little'),0]);return 0
  @Invoke
  def invoke(_,p,outp):
   q=p.contents;calls.append(fixups.main.image.vr.pl.serial(q));outp.contents.status=4;outp.contents.stop=q.target;outp.contents.missing=q.target;return 0
  bus=Bus(None,read,read,write,action);a=asmb.Result()
  alib.vm_sptm_main_asmb_at_reference(C.byref(bus),base,p.stop,p.x,p.sp,p.nzcv,8,invoke,None,C.byref(a))
  sr=workspace.Result();state=State();r=a;stage='asmb'
  if not a.status:
   assert a.stop==base+0x73878 and a.sp_known
   preserved=sum(1<<j for j in range(19,30))
   assert a.known_mask&preserved==preserved
   wlib.vm_sptm_boot_workspace_state_at_reference(C.byref(bus),base,a.pc,a.x,a.known_mask,a.sp,base+0x73914,8,invoke,None,C.byref(state),C.byref(sr));r=sr;stage='workspace'
  if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
  data=dict(stage=stage,result=fixups.main.image.vr.pl.serial(r),asmb=fixups.main.image.vr.pl.serial(a),workspace=fixups.main.image.vr.pl.serial(sr),state=fixups.main.image.vr.pl.serial(state),
            errors=errors,strict=strict,calls=calls,accesses=rows,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],
            standard_pauth_keys={n:domain.cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},actual_main_caller_continuity=True,C_imports_target_RAM_or_Frame=False)
  snapshot=copy.deepcopy(data)
  if continuation is not None:snapshot['continuation']=continuation(dict(ctx,workspace_bus=bus,workspace_result=sr,workspace_state=state,workspace_callbacks=(read,write,action,invoke),workspace_accesses=rows,workspace_translated=translated,workspace_events=events,workspace_errors=errors,workspace_strict=strict,workspace_calls=calls))
  return snapshot
 return tail.reference(c,stages,out/'lineage',continuation=run)

def composed_compare(c,t,g,out):
 import sptm_main_entropy_tail_check as tail
 own=g
 for _ in range(7):own=own['continuation']
 errors=list(own['errors']);diff={};r=own['result'];s=own['state']
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if key=='overlays':diff[key]='all mutable physical RAM differs'
   else:
    x,y=t[key],own[key]
    if isinstance(x,list):
     j=next((j for j,(a,b)in enumerate(zip(x,y))if a!=b),min(len(x),len(y)));diff[key]=dict(index=j,original=x[max(0,j-2):j+5],C=y[max(0,j-2):j+5],counts=[len(x),len(y)])
    else:diff[key]=[x,y]
 if(t['status'],t['stop'])!=(r['status'],r['stop'])or t['strict']!=own['strict']:errors.append('strict/stop')
 if not t['status']:
  f=t['frame'];bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
  if bad:errors.append('defined GPRs '+str(bad))
  if(s['sp'],s['pc'])!=(f['sp'],f['pc']):errors.append('SP/PC')
  if own['calls']or t['pending']:errors.append('unexpected service')
 else:
  if t['pending']:
   p=t['pending'][0];q=r['pending']
   if any(p[k]!=q[k]for k in ('pc','target','return_pc'))or any(q['defined_argument_mask']>>j&1 and p['arguments'][j]!=q['arguments'][j]for j in range(8)):errors.append('pending arguments')
 result=dict(status='FAIL'if errors else'PASS_SAME_MAIN_ENTROPY_ASMB_WORKSPACE',errors=errors,new_original_words=t['newly_executed_words'],ordered_accesses=len(t['accesses']),all_mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),PAuth_actions=sum(isinstance(v['kind'],int)for v in t['architecture_events']),DC_ZVA=sum(v['kind']=='dc_zva'for v in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_GPRs=[j for j in range(31)if s['known_mask']>>j&1],actual_main_caller_continuity=True,workspace=r,old_guest_scopes_reexecuted=0,native_boot_admission=False)
 save(out/'difference.json',diff);save(out/'checks.json',result);return result

def compose(out,reference_name):
 import sptm_main_entropy_tail_check as tail
 out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='source21 memory-map properties added to the raw no-template software tree let the actual second-entropy return reach optionalASMB then initialize its own workspace',expected='same main caller PC/SP and own DT globals; all original words/accesses/PAuth/DCZVA/allRAM and known continuation GPRs equal C, no helper ABI register overrides',reject='helper fixture globals/state installed into main, old target ancestor transplanted across changed raw tree, wrong source workspace range, missing backing silently zeroed',native_boot_admission=False))
 c=composed_fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 full,stages,parent,tt=main_parent(c,out/'producer')
 assert not c['helper_blocks'] and not c['helper_abi']['x']and parent['frame']['pc']==c['helper_abi']['entry']
 tp=out/'target.json.gz'
 if not tp.exists():
  _,_,source=workspace.bind(full);save(out/'source.json',source)
  compressed(tp,original_main(full,parent,out))
 t=load(tp);print(dict(new_original_words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 co=out/reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,composed_reference(c,stages,co))
 g=load(cp)
 # New raw-tree producers have their own original targets; compare their
 # snapshots in this single C composition, without repeating any C run.
 prefix=out/'producer/prefix'
 dt_target=load(prefix/'new-tree-prefix/DT-target.json.gz')
 dr=tail.dtmain.compare(c,dt_target,g,co/'lineage/lineage/lineage');assert not dr['errors'],dr
 first_target=load(prefix/'first-entropy-target.json.gz')
 er=tail.entropy.compare(c,first_target,g,co/'lineage/lineage');assert not er['errors'],er
 tr=tail.compare(c,tt,g,co/'lineage');assert not tr['errors'],tr
 result=composed_compare(c,t,g,co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result

def state_abi(out,reference_name):
 import sptm_memmove_relocated_check as live
 out.mkdir(parents=True,exist_ok=True)
 ep=out/'experiment.json'
 if not ep.exists():save(ep,dict(hypothesis='new workspace continuation API exports only actual caller-defined GPRs and callee-saved known inputs at73914',expected='same saved15876 original words and allRAM/accesses/actions plus all exported GPRs/SP/PC match; X30/NZCV/SIMD remain unknown',reject='raw BL return treated as signedLR, inherited volatile values declared known, target state imported into C',old_guest_scopes_reexecuted=0))
 c=workspace.fixture(cpu=True)
 c['workspace_state_input_known_mask']=(1<<31)-1
 source=Q/'sptm-boot-workspace-relocated/mmu'
 original=load(source/c['name']/'target.json.gz')
 stages,parent=live.boot.replay_prefix(c,out)
 co=out/reference_name;co.mkdir(exist_ok=True)
 lib=workspace.build(co)
 lib.vm_sptm_boot_workspace_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,U,C.c_uint,live.Invoke,C.c_void_p,C.POINTER(State),C.POINTER(workspace.Result)]
 def call(h):
  f=h['helper_frame'];r=workspace.Result();s=State()
  lib.vm_sptm_boot_workspace_state_at_reference(C.byref(h['helper_bus']),live.fixups.base(c),f['pc'],(U*31)(*f['x']),c['workspace_state_input_known_mask'],f['sp'],c['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(s),C.byref(r))
  h['workspace_state']=live.fixups.main.image.vr.pl.serial(s)
  return r
 def continuation(ctx):
  h=live.live_context(ctx,c,extra_action=workspace.mmu_extra_action)
  r=call(h);data=live.finish(h,r);data['workspace_state']=h['workspace_state'];return data
 cp=co/'C.json.gz'
 if not cp.exists():
  mainlib=live.fixups.build(co/'main');parentlib=live.fixups.mmu.build(co/'ancestor')
  compressed(cp,live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=continuation))
 g=load(cp)
 own=g['continuation']['continuation'];s=own['workspace_state'];r=own['result'];errors=list(own['errors'])
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if original[key]!=own[key]:errors.append(key)
 f=original['frame'];bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
 if bad:errors.append('defined GPRs: '+str(bad))
 if s['sp']!=f['sp']or s['pc']!=f['pc']:errors.append('SP/PC')
 if s['known_mask']>>30&1:errors.append('unsigned LR declared known')
 if r['status']or r['stop']!=f['pc']or own['strict']:errors.append('workspace completion')
 result=dict(status='FAIL'if errors else'PASS_WORKSPACE_CONTINUATION_STATE',errors=errors,known_GPRs=[j for j in range(31)if s['known_mask']>>j&1],state=s,original_words_reused=original['newly_executed_words'],old_guest_scopes_reexecuted=0,full_NZCV_SIMD_compared=False,all_RAM_and_ordered_accesses_compared=True)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result,flush=True);assert not errors,result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-workspace');p.add_argument('--reference-name',default='C-v1');p.add_argument('--abi-state',action='store_true');a=p.parse_args()
 if a.abi_state:state_abi(a.output/'abi-state',a.reference_name)
 else:compose(a.output/'same-main',a.reference_name)

if __name__=='__main__':main()
