"""Publish actual same-main TTBR contexts on each owned software CPU."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess,traceback
from pathlib import Path
import sptm_main_source_ordering_check as prior
from vnode_reference_check import U,Bus,Read,Write,Action,load,save,compressed

Q=prior.Q;fixups=prior.fixups;source=prior.source;SOURCE=Q/'sptm-main-source-ordering';HERE=Path(__file__).resolve().parent
PROFILE=dict(backend='Unicorn 2.1.4 UC_TLB_CPU',processing_elements=1,memory='Normal RAM',commit='synchronous program order',observers='no device, DMA or asynchronous observer',registers='actual current CPU TTBR bank',synchronization='actual bound ISB and VMALLE1 on same CPU; no host TLB flush',nXS_completion='unimplemented; strict before DSB NSHnXS',native_observation=False)

class Result(C.Structure):
 _fields_=[(n,U)for n in'stop missing width reads actions root0 root1'.split()]+[('status',C.c_uint)]

def banks(cpu):return{name:cpu.cpr_read(*enc)for name,enc in{'ttbr0_el1':(3,0,2,0,0),'ttbr1_el1':(3,0,2,0,1)}.items()}

def materialize(cpu,overlays):
 """CPU transport for already-produced bytes, never new Reader backing."""
 pages=set();known=0
 for block in overlays:
  start=block['address'];data=bytes.fromhex(block['data'])
  if not data:continue
  for page in range(start&~0xfff,((start+len(data)-1)&~0xfff)+1,0x1000):
   if page in pages:continue
   if not any(lo<=page and page+0xfff<=hi for lo,hi,_ in cpu.mem_regions()):cpu.mem_map(page,0x1000)
   pages.add(page)
  cpu.mem_write(start,data);known+=len(data)
 return dict(known_bytes=known,physical_transport_pages=len(pages),Reader_bytes_added=0)

class ContextDomain:
 def __init__(self,c):self.c=c;self.published=0;self.fetch_epoch=0;self.TLBI_issued=0
 def step(self,cpu,regs,reader,words,kind,pc,operand):
  B=fixups.base(self.c);word=int.from_bytes(words[pc],'little');before=banks(cpu)
  sites={B+0x893a4:(13,0xd5182008),B+0x893a8:(11,0xd5033fdf),B+0x893b8:(13,0xd5182028),B+0x893bc:(11,0xd5033fdf),B+0x893c0:(20,0xd508871f)}
  known=self.c.get('context_software_domain')==PROFILE and sites.get(pc)==(kind,word)
  event=dict(kind=kind,pc=pc,word=word,operand=operand,known=known,before=before,hardware_completion=False)
  if not known:
   event['reason']='DSB NSHnXS is unsupported by this backend and its software completion is unimplemented'if(pc,word)==(B+0x893c4,0xd503363f)else'next context operation is unimplemented'
   return False,event
  # Require the fetch to be backed through the current actual published root.
  physical,path=fixups.mmu.tables.walk(reader,before['ttbr1_el1'if pc>>63 else'ttbr0_el1'],pc)
  if physical is None:event.update(known=False,reason='current produced root has no instruction mapping',path=path);return False,event
  assert reader.read(physical,4)==words[pc]
  if kind==13:cpu.reg_write(fixups.rid(8),operand)
  try:cpu.emu_start(pc,0,count=1)
  except fixups.uc.UcError as e:
   event.update(known=False,reason=str(e),after=banks(cpu),backend_stop=cpu.reg_read(fixups.A.UC_ARM64_REG_PC));return False,event
  assert cpu.reg_read(fixups.A.UC_ARM64_REG_PC)==pc+4
  after=banks(cpu)
  if kind==13:
   name='ttbr0_el1'if pc==B+0x893a4 else'ttbr1_el1';assert after[name]==operand;regs[name]=after[name];self.published+=1;event.update(register=name,value=after[name])
  elif kind==20:self.TLBI_issued+=1;event.update(tlbi='vmalle1',issued=self.TLBI_issued)
  else:self.fetch_epoch+=1;event.update(barrier='isb',fetch_epoch=self.fetch_epoch)
  event.update(after=after,execution='actual original same-owned-CPU instruction',fetch_physical=physical,fetch_path=path)
  return True,event

def fixture():
 c=copy.deepcopy(load(SOURCE/'input.json.gz'));c['helper_ranges']+=[[0x893d0,0x8942c]]
 c['context_software_domain']=copy.deepcopy(PROFILE);c['context_scope']='actual TTBR0/TTBR1 publication and current-CPU ISBs/VMALLE1; first unresolved subsequent operation retained'
 return c

def context(c,out):
 _,stages,_=source.main.tail.read_parent(source.main.OLD/'producer/prefix');t=load(SOURCE/'target.json.gz');assert(t['status'],t['stop'])==(3,fixups.base(c)+0x893a4)
 p=out/'own-C-predecessor.json.gz'
 if not p.exists():
  g=load(SOURCE/'C-v1/C.json.gz');assert(g['result']['status'],g['result']['stop'])==(3,fixups.base(c)+0x893a4)
  compressed(p,dict(result=g['result'],final_state=g['final_state'],overlays=g['overlays'],standard_pauth_keys=g['standard_pauth_keys'],architecture=g['architecture'],source=str(SOURCE/'C-v1/C.json.gz'),original_state_imported=False))
 save(out/'predecessor.json',dict(status='PASS',source_check=str(SOURCE/'C-v1/checks.json'),own_original=str(SOURCE/'target.json.gz'),own_C=str(p),old_guest_words_reexecuted=0,old_C_producers_reexecuted=0))
 return source.top.after(stages[-1],t),t

def after(parent,t):
 """Carry the newly published original control bank into a later resume."""
 own=source.top.after(parent,t);own['architecture']=copy.deepcopy(t['architecture']);return own

def original(c,parent,t,out):
 workspace=source.workspace;modules=(workspace,workspace.entry,workspace.live);old=[(m,m.inspect)for m in modules];real=inspect
 class ScopedInspect:
  @staticmethod
  def getsource(fn):
   text=real.getsource(fn)
   if fn is fixups.original:
    marker=" initial=copy.deepcopy(resume['initial_frame'])if resume else frame();boundary="
    text=text.replace(marker," from sptm_main_source_context_check import ContextDomain,banks,materialize\n context_domain=ContextDomain(c);context_bank_before=banks(u);transport=materialize(u,resume['overlays'])\n"+marker)
    text=text.replace(' reader.close();return result'," result.update(architecture=dict(PSTATE=u.reg_read(A.UC_ARM64_REG_PSTATE),registers=regs),software_cpu_bank_before=context_bank_before,software_cpu_bank_after=banks(u),context_published=context_domain.published,context_fetch_epoch=context_domain.fetch_epoch,TLBI_issued=context_domain.TLBI_issued,physical_transport=transport)\n reader.close();return result")
   if fn is workspace.live.original:
    marker='    ns=dict(vars(fixups));';assert marker in text
    check="""  if op in('msr','isb','tlbi','dsb'):
   word=int.from_bytes(w[pc],'little');kind=13 if op=='msr'else 20 if op=='tlbi'else 11;operand=u.reg_read(rid(8))if kind==13 else 0 if kind==20 else word
   known,arch_event=context_domain.step(u,regs,reader,w,kind,pc,operand);events.append(arch_event)
   if not known:strict.append([3,pc,word,0]);break
   if known:trace.append(pc);continue
  try:u.emu_start(pc,0,count=1)"""
    text=text.replace(marker,"    text=text.replace(\"regs=parent['architecture']['registers']\",\"regs=copy.deepcopy(parent['architecture']['registers'])\")\n    text=text.replace('  try:u.emu_start(pc,0,count=1)',"+repr(check)+")\n"+marker)
   return text
 try:
  for m,_ in old:m.inspect=ScopedInspect
  cc=copy.deepcopy(c);cc['helper_abi']['ret']=fixups.base(c)+0x8942c
  return workspace.original(cc,parent,out,resume=prior.prior.prior.prior.compact(t))
 finally:
  for m,v in old:m.inspect=v

def build(out):
 out.mkdir(exist_ok=True)
 for name in('sptm_main_source_context.c','sptm_main_source_context.h','sptm_boot_allocate.h'):
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires fresh reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_main_source_context.c'),'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_main_source_context_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(prior.prior.sort.State),C.POINTER(Result),C.POINTER(prior.prior.sort.State)];return lib

def reference(c,saved,out):
 lib=build(out);reader,d=prior.prior.restore_C(c,saved);transport=materialize(d.cpu,saved['overlays']);before=banks(d.cpu);driver=ContextDomain(c);rows=[];paths=[];events=[];strict=[];errors=[]
 entry=prior.prior.state_from(saved['final_state'],prior.prior.sort.State)
 # Restore the known own-C frame fields; the architecture CPU previously
 # served only as a PAuth/control carrier alongside the structured state.
 if entry.sp_known:d.cpu.reg_write(fixups.A.UC_ARM64_REG_SP,entry.sp)
 if entry.nzcv_known:d.cpu.reg_write(fixups.A.UC_ARM64_REG_NZCV,entry.nzcv<<28)
 @Read
 def read(_,pc,a,n,v):
  physical=a
  try:
   physical,path=fixups.mmu.tables.walk(reader,d.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
   if physical is None:raise prior.prior.live.Unbacked(a,n,'current produced translation missing')
   data=reader.read(physical,n)
  except prior.prior.live.Unbacked as e:strict.append([1,pc,physical,n,str(e)]);return 0
  v[0]=int.from_bytes(data,'little');rows.append(['r',pc,a,n,data.hex()]);paths.append(dict(mode='r',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
 @Write
 def write(_,pc,a,n,v):strict.append([2,pc,a,n]);return 0
 @Action
 def action(_,kind,pc,operand,v):
  try:
   known,event=driver.step(d.cpu,d.regs,reader,d.main_words,kind,pc,operand);events.append(event)
   if not known:strict.append([3,pc,int.from_bytes(d.main_words[pc],'little'),0]);return 0
   v[0]=0;return 1
  except Exception as e:errors.append(str(e));strict.append([3,pc,int.from_bytes(d.main_words[pc],'little'),0]);return 0
 try:
  bus=Bus(None,read,read,write,action);r=Result();s=prior.prior.sort.State();lib.vm_sptm_main_source_context_at_reference(C.byref(bus),fixups.base(c),fixups.base(c)+0x893a4,C.byref(entry),C.byref(r),C.byref(s));serial=fixups.main.image.vr.pl.serial
  return dict(result=serial(r),final_state=serial(s),accesses=rows,translated_accesses=paths,architecture_events=events,strict=strict,errors=errors,calls=[],overlays=reader.state()['overlays'],standard_pauth_keys={n:d.cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},software_cpu_bank_before=before,software_cpu_bank_after=banks(d.cpu),context_published=driver.published,context_fetch_epoch=driver.fetch_epoch,TLBI_issued=driver.TLBI_issued,physical_transport=transport,software_CPU_fetches=d.pac_fetches,architecture=dict(PSTATE=d.cpu.reg_read(fixups.A.UC_ARM64_REG_PSTATE),registers=d.regs),source=saved['source'],old_C_producers_reexecuted=0,original_state_imported=False)
 finally:reader.close()

def compare(c,t,g,out):
 errors=list(g['errors']);diff={};r=g['result'];s=g['final_state'];f=t['frame']
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys','software_cpu_bank_before','software_cpu_bank_after','context_published','context_fetch_epoch','TLBI_issued','physical_transport'):
  if t[key]!=g[key]:errors.append(key);diff[key]=dict(original=t[key]if key!='overlays'else'different',C=g[key]if key!='overlays'else'different')
 if(t['status'],t['stop'],[v[:4]for v in t['strict']])!=(r['status'],r['stop'],[v[:4]for v in g['strict']]):errors.append('strict/status')
 bad=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if bad:errors.append('known GPR '+str(bad))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if t['pending']or g['calls']:errors.append('pending')
 if(t['context_published'],t['context_fetch_epoch'],t['TLBI_issued'])!=(2,2,1):errors.append('context publication completion counts')
 row=dict(status='FAIL'if errors else'PASS_SAME_MAIN_SOURCE_CONTEXT',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),architecture_events=len(t['architecture_events']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),known_mask=hex(s['known_mask']),stop=hex(t['stop']),strict=t['strict'],result=r,software_domain=PROFILE,software_cpu_bank_before=g['software_cpu_bank_before'],software_cpu_bank_after=g['software_cpu_bank_after'],context_published=g['context_published'],context_fetch_epoch=g['context_fetch_epoch'],TLBI_issued=g['TLBI_issued'],old_guest_words_reexecuted=0,old_C_producers_reexecuted=0,same_main=True,original_state_imported_into_C=False)
 save(out/'difference.json',dict(**row,difference=diff,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-source-context');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output required';c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual published roots and same-CPU ISBs/VMALLE1 transition from prior produced translation context to the real own main root',expected='both own saved recipients publish actual TTBRs and execute current software CPU synchronization then retain first unsupported nXS barrier; all RAM/keys/fetch paths/accesses/events/knownCPU/banks agree',reject='old producer replay, new Reader backing, original state into C, host TLB flush, guessed hardware completion',software_domain=PROFILE))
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
