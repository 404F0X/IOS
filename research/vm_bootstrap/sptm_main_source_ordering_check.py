"""Same-main two DSB completions and actual owned TTBR0 bank read."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess,traceback
from pathlib import Path
import sptm_main_source_regions_check as prior
from vnode_reference_check import U,Bus,Read,Write,Action,load,save,compressed

Q=prior.Q;fixups=prior.fixups;source=prior.source;SOURCE=Q/'sptm-main-source-regions';HERE=Path(__file__).resolve().parent
PROFILE=dict(processing_elements=1,memory='Normal RAM',commit='synchronous program order',observers='no device, DMA or asynchronous observer',instruction_fetch='unchanged bound code and current produced translation context',completion='DSB ISHST completes own prior stores; DSB ISH completes own prior accesses',native_observation=False)

class Result(C.Structure):
 _fields_=[(n,U)for n in'stop missing width reads actions barriers_completed current_ttbr0 produced_ttbr0'.split()]+[('status',C.c_uint)]

class OrderingDomain:
 def __init__(self,c,prefix):self.c=c;self.prefix=prefix;self.completed=0
 def event(self,kind,pc,word,operand,bank,rows):
  B=fixups.base(self.c);known=self.c.get('ordering_software_domain')==PROFILE
  event=dict(kind=kind,pc=pc,word=word,operand=operand,known=False,hardware_completion=False)
  if kind==11 and(pc,word)in((B+0x89384,0xd5033a9f),(B+0x89388,0xd5033b9f))and known:
   self.completed+=1;a,w=prior.prior.public_counts(self.c,rows)
   event.update(known=True,barrier='dsb',scope='ishst'if pc==B+0x89384 else'ish',completion_epoch=self.completed,committed_public_accesses=self.prefix['public_accesses']+a,committed_public_writes=self.prefix['public_writes']+w,execution_domain='single-PE synchronous Normal RAM',instruction_context='unchanged own produced translation context')
  elif kind==12 and pc==B+0x8938c and word==0xd5382009 and known:
   event.update(known=True,register='ttbr0_el1',value=bank,execution='actual original Unicorn MRS instruction',source='this recipient current software CPU bank')
  else:event.update(register='ttbr0_el1'if kind==13 and pc==B+0x893a4 else None,before=bank,reason='next translation-context operation has no admitted continuation')
  return event

def fixture():
 c=copy.deepcopy(load(SOURCE/'input.json.gz'));c['helper_ranges']+=[[0x893a4,0x893d0]]
 c['ordering_software_domain']=copy.deepcopy(PROFILE);c['ordering_scope']='actual89384 DSBs and own TTBR0 read, stop before next unimplemented context operation'
 return c

def counts(c,prefix,stages):
 p={k:prefix[k]for k in('public_accesses','public_writes')}
 for t in stages:
  a,w=prior.prior.public_counts(c,t['accesses']);p['public_accesses']+=a;p['public_writes']+=w
 return p

def context(c,out):
 _,stages,_=source.main.tail.read_parent(source.main.OLD/'producer/prefix');t=load(SOURCE/'target.json.gz');assert(t['status'],t['stop'])==(3,fixups.base(c)+0x89384)
 op=out/'own-original-prefix.json'
 if not op.exists():
  initial=load(prior.SOURCE/'original-segments.json')[-1]['serial_barrier_state'];own=[load(SOURCE/name/'target.json.gz')for name in('regions-sort','phase')];save(op,counts(c,initial,own))
 cp=out/'own-C-predecessor.json.gz'
 if not cp.exists():
  g=load(SOURCE/'C-v1/C.json.gz');own=g['stages'][-1];assert(own['result']['status'],own['result']['stop'])==(3,fixups.base(c)+0x89384)
  inherited=load(SOURCE/'own-C-predecessor.json.gz')['barrier_completion'];prefix=counts(c,inherited,g['stages'])
  compressed(cp,dict(result=own['result'],final_state=own['final_state'],overlays=own['overlays'],standard_pauth_keys=own['standard_pauth_keys'],architecture=g['architecture'],ordering_prefix=prefix,source=str(SOURCE/'C-v1/C.json.gz'),target_state_imported=False))
 save(out/'predecessor.json',dict(status='PASS',source_check=str(SOURCE/'C-v1/checks.json'),own_original=str(SOURCE/'target.json.gz'),own_C=str(cp),old_guest_words_reexecuted=0,old_C_producers_reexecuted=0))
 return source.top.after(stages[-1],t),t

def original(c,parent,t,out):
 workspace=source.workspace;modules=(workspace,workspace.entry,workspace.live);old=[(m,m.inspect)for m in modules];real=inspect
 class ScopedInspect:
  @staticmethod
  def getsource(fn):
   text=real.getsource(fn)
   if fn is fixups.original:
    marker=" initial=copy.deepcopy(resume['initial_frame'])if resume else frame();boundary="
    text=text.replace(marker," from sptm_main_source_ordering_check import OrderingDomain\n ordering=OrderingDomain(c,c['own_ordering_prefix']);ordering_bank_before=u.cpr_read(3,0,2,0,0)\n"+marker)
    text=text.replace(' reader.close();return result'," result.update(software_cpu_bank_before=dict(ttbr0_el1=ordering_bank_before),software_cpu_bank_after=dict(ttbr0_el1=u.cpr_read(3,0,2,0,0)),ordering_completed=ordering.completed)\n reader.close();return result")
   if fn is workspace.live.original:
    marker='    ns=dict(vars(fixups));';assert marker in text
    check="""  if op in('dsb','isb','msr'):
   word=int.from_bytes(w[pc],'little');kind=13 if op=='msr'else 11;operand=u.reg_read(rid(int(d[pc][1].split(',')[-1].strip()[1:])))if kind==13 else word;bank=u.cpr_read(3,0,2,0,0)
   arch_event=ordering.event(kind,pc,word,operand,bank,accesses);events.append(arch_event)
   if not arch_event['known']:strict.append([3,pc,word,0]);break
  if op=='mrs':
   word=int.from_bytes(w[pc],'little');bank=u.cpr_read(3,0,2,0,0);arch_event=ordering.event(12,pc,word,word,bank,accesses);events.append(arch_event)
   if not arch_event['known']:strict.append([3,pc,word,0]);break
   u.emu_start(pc,0,count=1);assert u.reg_read(rid(9))==bank;trace.append(pc);continue
  try:u.emu_start(pc,0,count=1)"""
    text=text.replace(marker,"    text=text.replace('  try:u.emu_start(pc,0,count=1)',"+repr(check)+")\n"+marker)
   return text
 try:
  for m,_ in old:m.inspect=ScopedInspect
  cc=copy.deepcopy(c);cc['helper_abi']['ret']=fixups.base(c)+0x893d0;cc['own_ordering_prefix']=load(out/'own-original-prefix.json')
  return workspace.original(cc,parent,out,resume=prior.prior.prior.compact(t))
 finally:
  for m,v in old:m.inspect=v

def build(out):
 out.mkdir(exist_ok=True)
 for name in('sptm_main_source_ordering.c','sptm_main_source_ordering.h','sptm_boot_allocate.h'):
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires fresh reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_main_source_ordering.c'),'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_main_source_ordering_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(prior.sort.State),C.POINTER(Result),C.POINTER(prior.sort.State)];return lib

def reference(c,saved,out):
 lib=build(out);reader,d=prior.restore_C(c,saved);rows=[];paths=[];events=[];strict=[];errors=[];ordering=OrderingDomain(c,saved['ordering_prefix']);bank_before=d.cpu.cpr_read(3,0,2,0,0)
 @Read
 def read(_,pc,a,n,v):
  physical=a
  try:
   physical,path=fixups.mmu.tables.walk(reader,d.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
   if physical is None:raise prior.live.Unbacked(a,n,'own produced translation missing')
   data=reader.read(physical,n)
  except prior.live.Unbacked as e:strict.append([1,pc,physical,n,str(e)]);return 0
  v[0]=int.from_bytes(data,'little');rows.append(['r',pc,a,n,data.hex()]);paths.append(dict(mode='r',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
 @Write
 def write(_,pc,a,n,v):strict.append([2,pc,a,n]);return 0
 @Action
 def action(_,kind,pc,operand,v):
  try:
   word=int.from_bytes(d.main_words[pc],'little');bank=d.cpu.cpr_read(3,0,2,0,0);event=ordering.event(kind,pc,word,operand,bank,rows);events.append(event)
   if not event['known']:strict.append([3,pc,word,0]);return 0
   d.cpu.emu_start(pc,0,count=1)
   if kind==12:assert d.cpu.reg_read(fixups.rid(9))==bank;v[0]=d.cpu.reg_read(fixups.rid(9))
   else:v[0]=0
   return 1
  except Exception as e:errors.append(str(e));strict.append([3,pc,int.from_bytes(d.main_words[pc],'little'),0]);return 0
 try:
  bus=Bus(None,read,read,write,action);entry=prior.state_from(saved['final_state'],prior.sort.State);r=Result();s=prior.sort.State();lib.vm_sptm_main_source_ordering_at_reference(C.byref(bus),fixups.base(c),fixups.base(c)+0x89384,C.byref(entry),C.byref(r),C.byref(s));serial=fixups.main.image.vr.pl.serial
  return dict(result=serial(r),final_state=serial(s),accesses=rows,translated_accesses=paths,architecture_events=events,strict=strict,errors=errors,calls=[],overlays=reader.state()['overlays'],standard_pauth_keys={n:d.cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},software_cpu_bank_before=dict(ttbr0_el1=bank_before),software_cpu_bank_after=dict(ttbr0_el1=d.cpu.cpr_read(3,0,2,0,0)),ordering_completed=ordering.completed,PAuth_fetches=d.pac_fetches,ordering_prefix=saved['ordering_prefix'],architecture=saved['architecture'],source=saved['source'],old_C_producers_reexecuted=0,original_state_imported=False)
 finally:reader.close()

def compare(c,t,g,out):
 errors=list(g['errors']);diff={};r=g['result'];s=g['final_state'];f=t['frame']
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys','software_cpu_bank_before','software_cpu_bank_after','ordering_completed'):
  if t[key]!=g[key]:errors.append(key);diff[key]=dict(original=t[key]if key!='overlays'else'different',C=g[key]if key!='overlays'else'different')
 if(t['status'],t['stop'],[v[:4]for v in t['strict']])!=(r['status'],r['stop'],[v[:4]for v in g['strict']]):errors.append('strict/status')
 bad=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if bad:errors.append('known GPR '+str(bad))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if t['pending']or g['calls']:errors.append('pending')
 if r['barriers_completed']!=2 or g['software_cpu_bank_after']!=g['software_cpu_bank_before']:errors.append('two completions and unchanged bank')
 row=dict(status='FAIL'if errors else'PASS_SAME_MAIN_SOURCE_ORDERING',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),architecture_events=len(t['architecture_events']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),known_mask=hex(s['known_mask']),stop=hex(t['stop']),strict=t['strict'],result=r,software_domain=PROFILE,software_cpu_bank=g['software_cpu_bank_after'],old_guest_words_reexecuted=0,old_C_producers_reexecuted=0,same_main=True,original_state_imported_into_C=False)
 save(out/'difference.json',dict(**row,difference=diff,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-source-ordering');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output required';c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual two DSBs complete own already-synchronous single-PE RAM and MRS reads the current independent CPU bank',expected='same-main own checkpoints agree through branch to next unresolved context operation, all RAM/keys/accesses/events/knownCPU/banks equal',reject='old producer replay, original state into C, guessed register or new context write admitted',software_domain=PROFILE))
 try:
  parent,t=context(c,out);tp=out/'target.json.gz'
  if not tp.exists():compressed(tp,original(c,parent,t,out))
  t=load(tp);print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
  if a.targets_only:return
  co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
  if not cp.exists():compressed(cp,reference(c,load(out/'own-C-predecessor.json.gz'),co))
  row=compare(c,t,load(cp),co);save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
 except BaseException:save(out/'failure.json',dict(status='FAIL',traceback=traceback.format_exc()));raise

if __name__=='__main__':main()
