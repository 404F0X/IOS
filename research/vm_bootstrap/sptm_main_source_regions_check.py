"""Resume each own same-main commit recipient through regions/sort/phase."""
from __future__ import annotations
import argparse,copy,ctypes as C,gc,inspect,traceback
from pathlib import Path
import sptm_main_source_commit_check as prior
import sptm_layout_sort_check as sort
import sptm_boot_switch_relocated_check as switch
import sptm_layout_switch_check as phase
from vnode_reference_check import U,Bus,Read,Write,Action,Invoke,load,save,compressed

Q=prior.Q;source=prior.source;fixups=prior.fixups;live=sort.live;SOURCE=Q/'sptm-main-source-commit'

def fixture():
 c=copy.deepcopy(load(SOURCE/'input.json.gz'));B=fixups.base(c)
 c['helper_ranges']+=[[0x89094,0x89098],[0x88618,0x88770]]+copy.deepcopy(sort.qsort.RANGES)+copy.deepcopy(phase.RANGES)
 c.update(region_PAuth_known=True,qsort_BLRAA_known=True,qsort_return_pc=B+0x89098,switch_atomic_domain=copy.deepcopy(switch.ATOMIC_DOMAIN))
 c['regions_continuation']=dict(entry=B+0x89094,sort_boundary=B+0x89098,phase_boundary=B+0x893a4,
  C_resume='own passed independent-C checkpoint; all source/ambient writes, active frame, keys and original MMU context retained',original_resume='own passed original checkpoint',actual_main=True)
 return c

def context(c,out):
 _,stages,_=source.main.tail.read_parent(source.main.OLD/'producer/prefix')
 t=load(SOURCE/'target.json.gz');assert not t['status']and t['stop']==fixups.base(c)+0x89094
 cp=out/'own-C-predecessor.json.gz'
 if not cp.exists():
  g=load(SOURCE/'C-v1/C.json.gz');own=prior.find(g);assert not own['result']['status']and own['result']['stop']==fixups.base(c)+0x89094
  compressed(cp,dict(result=own['result'],final_state=own['final_state'],overlays=own['overlays'],standard_pauth_keys=own['standard_pauth_keys'],architecture={k:g['architecture'][k]for k in('PSTATE','registers')},barrier_completion=own['barrier_completion'],source=str(SOURCE/'C-v1/C.json.gz'),producer_check=str(SOURCE/'C-v1/checks.json'),target_state_imported=False))
  del g,own;gc.collect()
 save(out/'predecessor.json',dict(status='PASS',source_check=str(SOURCE/'C-v1/checks.json'),own_original_checkpoint=str(SOURCE/'target.json.gz'),own_C_checkpoint=str(cp),reused_original_words=load(SOURCE/'C-v1/checks.json')['new_original_words'],old_guest_words_reexecuted=0,old_C_producers_reexecuted=0,saved_C_state_origin='independent raw C producer recipient, not original target'))
 return source.top.after(stages[-1],t),t

def original(c,parent,t,out,stop):
 workspace=source.workspace;modules=(workspace,workspace.entry,workspace.live);old=[(m,m.inspect)for m in modules];real=inspect
 class ScopedInspect:
  @staticmethod
  def getsource(fn):
   text=real.getsource(fn)
   if fn is workspace.live.original:
    marker='    ns=dict(vars(fixups));';assert marker in text
    check="""  if op in('pacia','autibsp','blraa'):
   word=int.from_bytes(w[pc],'little');kind=21 if op=='pacia'else 22 if op=='autibsp'else 23
   if kind==21:assert d[pc]==('pacia','x16, x17')and word==0xdac10230
   elif kind==22:assert word==0xd50323ff
   register=16 if kind==21 else 30 if kind==22 else int(d[pc][1].split(',')[0][1:]);operand=u.reg_read(rid(register));modifier=u.reg_read(A.UC_ARM64_REG_SP)if kind==22 else u.reg_read(rid(17))
   u.emu_start(pc,0,count=1)
   arch_event=dict(kind=kind,pc=pc,word=word,operand=operand,modifier=modifier,value=u.reg_read(A.UC_ARM64_REG_PC)if kind==23 else u.reg_read(rid(register)),execution='actual original Unicorn PAuth instruction')
   if kind==23:arch_event['return_pc']=u.reg_read(rid(30));assert arch_event['return_pc']==pc+4
   events.append(arch_event);trace.append(pc);continue
  if op in('ldsetl','dsb','isb'):
   from sptm_boot_switch_relocated_check import switch_event
   word=int.from_bytes(w[pc],'little');arch_event=switch_event(c,pc,word);events.append(arch_event)
   if not arch_event['known']:strict.append([3,pc,word,0]);break
  try:u.emu_start(pc,0,count=1)"""
    text=text.replace(marker,"    text=text.replace('  try:u.emu_start(pc,0,count=1)',"+repr(check)+")\n"+marker)
   return text
 try:
  for m,_ in old:m.inspect=ScopedInspect
  cc=copy.deepcopy(c);cc['helper_abi']['ret']=stop
  return workspace.original(cc,parent,out,resume=prior.prior.compact(t))
 finally:
  for m,v in old:m.inspect=v

def original_stages(c,parent,state,out):
 result=[]
 for name,stop in(('regions-sort',fixups.base(c)+0x89098),('phase',fixups.base(c)+0x893a4)):
  folder=out/name;folder.mkdir(exist_ok=True);p=folder/'target.json.gz'
  if not p.exists():compressed(p,original(c,parent,state,folder,stop))
  t=load(p);result.append((name,t));print(dict(original_stage=name,words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
  if t['status']:break
  state=t
 compressed(out/'target.json.gz',prior.prior.compact(result[-1][1]));return result

def restore_C(c,saved):
 """Restore only a saved independent-C recipient; no function ABI reset."""
 reader=live.LoaderBacking(c['plan'])
 for block in saved['overlays']:reader.write(block['address'],bytes.fromhex(block['data']))
 d=object.__new__(fixups.Domain);d.c=c;d.regs=copy.deepcopy(saved['architecture']['registers']);d.regs.update(saved['standard_pauth_keys']);d.pstate=saved['architecture']['PSTATE']
 d.cpu=fixups.uc.Uc(fixups.uc.UC_ARCH_ARM64,fixups.uc.UC_MODE_ARM);d.cpu.ctl_set_cpu_model(fixups.A.UC_CPU_ARM64_MAX);d.cpu.ctl_set_tlb_mode(fixups.uc.UC_TLB_CPU)
 d.cpu.cpr_write(3,6,1,1,0,c['pauth_backend_access']['SCR_EL3']);d.cpu.cpr_write(3,4,1,1,0,c['pauth_backend_access']['HCR_EL2']);d.cpu.reg_write(fixups.A.UC_ARM64_REG_PSTATE,d.pstate);d.cpu.cpr_write(3,0,1,0,0,0)
 for name,enc in fixups.mmu.prior.KEY_ENCODINGS.items():d.cpu.cpr_write(*enc,saved['standard_pauth_keys'][name])
 loadbase=c['image_load_base'];size=c['plan']['images']['SPTM']['image_size'];d.cpu.mem_map(loadbase,size);d.cpu.mem_write(loadbase,reader.read(loadbase,size));d.main_reader=reader;d.main_physical_pages=set(range(loadbase,loadbase+size,0x1000))
 for name,enc in {'tcr_el1':(3,0,2,0,2),'ttbr0_el1':(3,0,2,0,0),'ttbr1_el1':(3,0,2,0,1),'mair_el1':(3,0,10,2,0),'sctlr_el1':(3,0,1,0,0)}.items():d.cpu.cpr_write(*enc,d.regs[name])
 d.cpu.reg_write(fixups.A.UC_ARM64_REG_PSTATE,d.pstate);d.main_words,d.main_decoded,_=sort.qsort.bind(c);d.pac_events=[];d.pac_fetches=[]
 def fetch(u,pc,n,_):
  physical,path=fixups.mmu.tables.walk(reader,d.regs['ttbr1_el1'if pc>>63 else'ttbr0_el1'],pc)
  assert physical is not None and reader.read(physical,n)==d.main_words[pc]
  d.pac_fetches.append(dict(pc=pc,physical=physical,word=reader.read(physical,n).hex(),path=path))
 d.cpu.hook_add(fixups.uc.UC_HOOK_CODE,fetch)
 assert reader.state()['overlays']==saved['overlays']
 assert all(d.cpu.cpr_read(*enc)==saved['standard_pauth_keys'][name]for name,enc in fixups.mmu.prior.KEY_ENCODINGS.items())
 return reader,d

def state_from(saved,cls):
 s=cls();s.x[:]=saved['x']
 for name in('known_mask','sp','nzcv','sp_known','nzcv_known'):setattr(s,name,saved[name])
 return s

def reference(c,saved,out):
 slib=sort.build(out/'sort');plib=switch.build(out/'phase');reader,domain=restore_C(c,saved);serial=fixups.main.image.vr.pl.serial
 rows=[];paths=[];events=[];errors=[];strict=[];calls=[]
 h=dict(domain=domain,reader=reader,helper_words=domain.main_words,helper_decoded=domain.main_decoded,helper_events=events,helper_strict=strict)
 def translate(a,n):
  physical,path=fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
  if physical is None:raise live.Unbacked(a,n,'own C-produced translation missing')
  return physical,path
 @Read
 def read(_,pc,a,n,v):
  physical=a
  try:physical,path=translate(a,n);data=reader.read(physical,n)
  except live.Unbacked as e:strict.append([1,pc,physical,n,str(e)]);return 0
  v[0]=int.from_bytes(data,'little');rows.append(['r',pc,a,n,data.hex()]);paths.append(dict(mode='r',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
 @Write
 def write(_,pc,a,n,v):
  physical=a
  try:physical,path=translate(a,n);data=(v&((1<<(8*n))-1)).to_bytes(n,'little');domain.write_physical(physical,data)
  except live.Unbacked as e:strict.append([2,pc,physical,n,str(e)]);return 0
  rows.append(['w',pc,a,n,data.hex()]);paths.append(dict(mode='w',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
 @Action
 def action(_,kind,pc,operand,v):
  try:
   if kind in(16,17):v[0]=domain.pac(kind,pc,operand,v[0]);events.append(copy.deepcopy(domain.pac_events[-1]));return 1
   if kind in(18,19):
    assert domain.main_decoded[pc][0]in('retab','retaa');modifier=v[0];domain.cpu.reg_write(fixups.rid(30),operand);domain.cpu.reg_write(fixups.A.UC_ARM64_REG_SP,modifier);domain.cpu.emu_start(pc,0,count=1);v[0]=domain.cpu.reg_read(fixups.A.UC_ARM64_REG_PC)
    events.append(dict(kind=kind,pc=pc,word=int.from_bytes(domain.main_words[pc],'little'),operand=operand,modifier=modifier,value=v[0],execution='actual original Unicorn PAuth instruction'));return 1
   if kind in(21,22,23):return int(sort.qsort.extra_action(kind,pc,operand,v,h))
   if kind==11:return int(switch.extra_action(kind,pc,operand,v,h))
   raise ValueError('unresolved architecture action '+str(kind))
  except Exception as e:errors.append(str(e));strict.append([3,pc,int.from_bytes(domain.main_words[pc],'little'),0]);return 0
 @Invoke
 def invoke(_,p,r):
  call=p.contents;calls.append(serial(call));r.contents.status=4;r.contents.stop=call.target;r.contents.missing=call.target;return 0
 bus=Bus(None,read,read,write,action);stages=[];B=fixups.base(c);state=state_from(saved['final_state'],sort.State)
 def snapshot(name,r,s,start):
  if r.status and len(strict)==start[4]:strict.append([r.status,r.stop,r.missing,r.width])
  data=dict(scope=name,result=serial(r),final_state=serial(s),overlays=reader.state()['overlays'],standard_pauth_keys={n:domain.cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()})
  for k,g,j in zip(('accesses','translated_accesses','architecture_events','errors','strict','calls'),(rows,paths,events,errors,strict,calls),start):data[k]=copy.deepcopy(g[j:])
  stages.append(data)
 try:
  start=[len(g)for g in(rows,paths,events,errors,strict,calls)];r=sort.Result();s=sort.State();slib.vm_sptm_boot_layout_sort_state_at_reference(C.byref(bus),B,B+0x89094,C.byref(state),8,invoke,None,C.byref(r),C.byref(s));snapshot('regions-sort',r,s,start)
  if not r.status:
   assert r.stop==B+0x89098
   start=[len(g)for g in(rows,paths,events,errors,strict,calls)];pr=switch.Result();ps=switch.State();entry=switch.State.from_buffer_copy(s);plib.vm_sptm_boot_switch_state_at_reference(C.byref(bus),B,B+0x89098,C.byref(entry),8,invoke,None,C.byref(pr),C.byref(ps));snapshot('phase',pr,ps,start)
  return dict(scope='same-main-source-regions-phase',stages=stages,own_C_predecessor=saved['source'],old_C_producers_reexecuted=0,original_state_imported=False,PAuth_fetches=domain.pac_fetches,architecture=saved['architecture'])
 finally:reader.close()

def compare(c,targets,g,out):
 errors=[];reports=[];B=fixups.base(c)
 if len(targets)!=len(g['stages']):errors.append('stage count')
 for(name,t),own in zip(targets,g['stages']):
  assert name==own['scope'];bad=list(own['errors']);diff={};r=own['result'];s=own['final_state'];f=t['frame']
  for k in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
   a,z=t[k],own[k]
   if a!=z:
    bad.append(k)
    if isinstance(a,list):
     j=next((i for i,(x,y)in enumerate(zip(a,z))if x!=y),min(len(a),len(z)));diff[k]=dict(index=j,counts=[len(a),len(z)],original=a[max(0,j-1):j+2],C=z[max(0,j-1):j+2])
    else:diff[k]='different'
  if(t['status'],t['stop'],[v[:4]for v in t['strict']])!=(r['status'],r['stop'],[v[:4]for v in own['strict']]):bad.append('status/strict')
  wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
  if wrong:bad.append('known GPR '+str(wrong))
  if s['sp_known']and s['sp']!=f['sp']:bad.append('SP')
  if s['nzcv_known']and s['nzcv']!=f['nzcv']:bad.append('NZCV')
  if len(t['pending'])!=len(own['calls']):bad.append('pending count')
  for a,z in zip(t['pending'],own['calls']):
   if any(a[k]!=z[k]for k in('pc','target','return_pc'))or any(z['defined_argument_mask']>>i&1 and a['arguments'][i]!=z['arguments'][i]for i in range(8)):bad.append('pending call')
  if name=='regions-sort':
   beats=[v for v in own['accesses']if v[0]=='r'and v[1]==B+0x8864c]
   if len(beats)!=2 or f['q'][:32]!=''.join(v[4]for v in beats):bad.append('actual Q0 producer')
  report=dict(stage=name,status='FAIL'if bad else'PASS',errors=bad,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),architecture_events=len(t['architecture_events']),PAuth_events=sum(v['kind']in(16,17,18,19,21,22,23)for v in t['architecture_events']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),result=r)
  save(out/(name+'-difference.json'),dict(**report,difference=diff,final_state=s,original_frame=f));reports.append(report);errors.extend(name+': '+v for v in bad)
 row=dict(status='FAIL'if errors else'PASS_SAME_MAIN_SOURCE_REGIONS_PHASE',errors=errors,stages=reports,new_original_words=sum(t['instructions']for _,t in targets),old_guest_words_reexecuted=0,old_C_producers_reexecuted=0,C_state_source='own independent C commit checkpoint',same_main=True,actual_descriptors=22,original_state_imported_into_C=False,phase_atomic_software_domain=switch.ATOMIC_DOMAIN,native_boot_admission=False)
 save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-source-regions');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output required';c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual same-main22-descriptor commit recipient produces regions and real sort then consumes its actual DT during phase publication',expected='own saved original and independent-C checkpoints advance without producer replay, compare every access/path/action/RAM/key/knownCPU at each stage; first unresolved phase input or architecture retained',reject='functionABI descriptor inventory, helper query/register reset, original state into C, hidden service success, passed guest rerun',software_atomic_domain=switch.ATOMIC_DOMAIN))
 try:
  parent,t=context(c,out)
  if not a.reference_only:targets=original_stages(c,parent,t,out)
  if a.targets_only:return
  co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
  if not cp.exists():compressed(cp,reference(c,load(out/'own-C-predecessor.json.gz'),co))
  if a.reference_only:return
  row=compare(c,targets,load(cp),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
 except BaseException:save(out/'failure.json',dict(status='FAIL',traceback=traceback.format_exc()));raise

if __name__=='__main__':main()
