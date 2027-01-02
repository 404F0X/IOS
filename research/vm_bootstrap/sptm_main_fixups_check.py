"""Real MMU ancestor -> all438 main fixups; independent live C producer Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import unicorn as uc
from unicorn import arm64_const as A
import sptm_main_entry_check as main
import sptm_entry_mmu_check as mmu
from sptm_loader_backing import LoaderBacking,Unbacked
from vnode_reference_check import U,Bus,Read,Write,Action,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=mmu.Q;M=(1<<64)-1
Result=main.Result
RAW_UNUSED={19:0x66110013,27:0x6611001b,28:0x6611001c,29:0x6611001d}

def base(c):return(c['image_load_base']-0x4000+c['fields']['virt_base']-c['fields']['phys_base'])&M
def pa(c,off):return c['image_load_base']+off-0x4000
def rid(n):return mmu.rid(n)

def bind(c):
 w,d,src=main.bind();delta=(base(c)-main.B)&M
 words={(pc+delta)&M:v for pc,v in w.items()};decoded={}
 cs=main.image.vr.Cs(main.image.vr.CS_ARCH_ARM64,main.image.vr.CS_MODE_ARM);r=LoaderBacking(c['plan'])
 try:
  for pc,v in words.items():
   assert r.read(pa(c,pc-base(c)),4)==v
   inst=next(cs.disasm(v,pc));decoded[pc]=(inst.mnemonic,inst.op_str)
 finally:r.close()
 return words,decoded,dict(linked_source=src,actual_image_base=base(c),entry=base(c)+0x73638,boundary=base(c)+0x73670,
  physical_loader_row=c['image_load_base'],words=[[pc,v.hex(),*decoded[pc]]for pc,v in sorted(words.items())],
  semantic_boundary='structured C arithmetic/dispatch plus actual PAuth instructions on its own independently produced CPU/16KiB page tables')

def declare_inputs(k,c):
 # Existing source-rule raw caller registers, never completed main inputs.
 c['main_unused_raw_registers']={str(n):v for n,v in RAW_UNUSED.items()}
 c['main_unused_raw_SIMD']='all zero; old prefix has no SIMD register access'
 return c

def fixture(parent=Q/'sptm-entry-mmu'):
 c=copy.deepcopy(next(c for c in load(Path(parent)/'inputs.json.gz')if c['name']=='community-shadow'))
 c['main_name']='same-source-loader-MMU-to-full438-main';declare_inputs(None,c)
 return c

def abi(c,frame=None):
 if frame is not None:return dict(entry=frame['pc'],registers=list(frame['x']),sp=frame['sp'],nzcv=frame['nzcv']>>28)
 return dict(entry=base(c)+0x73638,stop_pc=base(c)+0x73670)

def prefix_proof(c,parent,out):
 paths=[Q/'sptm-entry-tables/aligned-target.json.gz',Q/'sptm-entry-source-control/source-SPRR-complete-host-target.json.gz',
        Q/'sptm-entry-pauth/cold-source-ready-target.json.gz',Path(parent)/'community-shadow-target.json.gz']
 stages=[load(p)for p in paths];cs=main.image.vr.Cs(main.image.vr.CS_ARCH_ARM64,main.image.vr.CS_MODE_ARM);cs.detail=True
 untouched={n:[]for n in RAW_UNUSED};words=0;SIMD=[]
 for stage in stages:
  for pc,hexword in stage['trace']:
   inst=next(cs.disasm(bytes.fromhex(hexword),pc));reads,writes=inst.regs_access();names={inst.reg_name(r)for r in reads+writes}
   for n in RAW_UNUSED:
    if names&{f'x{n}',f'w{n}'}:untouched[n].append([pc,inst.mnemonic,inst.op_str])
   if any(name and name[0]in 'bhdqsv'and name[1:].isdigit()for name in names):SIMD.append([pc,sorted(names)])
   words+=1
 assert not any(untouched.values())and not SIMD,(untouched,SIMD)
 r=LoaderBacking(c['plan']);r.write(c['bootargs_address'],bytes.fromhex(c['partial_bootargs']));reads=0
 try:
  for mode,pc,a,n,data in stages[-1]['accesses']:
   raw=bytes.fromhex(data)
   if mode=='r':assert r.read(a,n)==raw,('prefix raw read changed',hex(pc),hex(a));reads+=1
   else:r.write(a,raw)
  assert r.state()['overlays']==stages[-1]['overlays']
 finally:r.close()
 proof=dict(status='PASS',original_guest_words_reexecuted=0,retired_words_register_read_write_proof=words,
  raw_registers=c['main_unused_raw_registers'],unused_register_accesses=untouched,SIMD_accesses=SIMD,
  ordered_read_proof=reads,accesses=len(stages[-1]['accesses']),source_rule='sptm_entry_tables_check.original: registers=[0x66110000+j for j in range(31)]',
  stages=[str(p)for p in paths],same_source_loader_and_prefix_inputs=True)
 save(out/'prefix-read-proof.json',proof);return stages,proof

class Domain(mmu.Domain):
 """Keep CPU key MSRs from the independent C producer live into main PAC."""
 def __init__(self,*args,**kw):
  super().__init__(*args,**kw);self.pac_events=[];self.key_events=[];self.pac_fetches=[]
  self.cpu=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);self.cpu.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);self.cpu.ctl_set_tlb_mode(uc.UC_TLB_CPU)
  self.cpu.cpr_write(3,6,1,1,0,self.c['pauth_backend_access']['SCR_EL3']);self.cpu.cpr_write(3,4,1,1,0,self.c['pauth_backend_access']['HCR_EL2'])
  self.cpu.reg_write(A.UC_ARM64_REG_PSTATE,5);self.cpu.cpr_write(3,0,1,0,0,0)
  self.pages={pc&~0xfff for pc in self.words}
  for page in self.pages:self.cpu.mem_map(page,0x1000)
  for pc,(word,_,_)in self.words.items():self.cpu.mem_write(pc,word)
  self.actual_key_writes=set();self.main_reader=None
 def call(self,kind,pc,operand):
  known,value=super().call(kind,pc,operand)
  if known and kind==13:
   name=self.words[pc][2].split(',')[0]
   if name in mmu.prior.KEY_ENCODINGS:
    self.cpu.reg_write(A.UC_ARM64_REG_PSTATE,self.pstate);self.cpu.reg_write(rid(0),operand)
    self.cpu.emu_start(pc,0,count=1)
    assert self.cpu.cpr_read(*mmu.prior.KEY_ENCODINGS[name])==operand
    self.actual_key_writes.add(name);self.key_events.append(dict(pc=pc,register=name,value=operand,word=self.words[pc][0].hex(),execution='actual original MSR in independent C CPU'))
  return known,value
 def prepare_main(self,reader):
  assert self.actual_key_writes==set(mmu.prior.KEY_ENCODINGS)
  for page in self.pages:self.cpu.mem_unmap(page,0x1000)
  loadbase=self.c['image_load_base'];size=self.c['plan']['images']['SPTM']['image_size']
  self.cpu.mem_map(loadbase,size);self.cpu.mem_write(loadbase,reader.read(loadbase,size));self.main_reader=reader
  self.main_physical_pages=set(range(loadbase,loadbase+size,0x1000))
  for name,enc in {'tcr_el1':(3,0,2,0,2),'ttbr0_el1':(3,0,2,0,0),'ttbr1_el1':(3,0,2,0,1),'mair_el1':(3,0,10,2,0),'sctlr_el1':(3,0,1,0,0)}.items():self.cpu.cpr_write(*enc,self.regs[name])
  self.cpu.reg_write(A.UC_ARM64_REG_PSTATE,self.pstate)
  self.main_words,self.main_decoded,_=bind(self.c)
  def code(u,pc,n,_):
   physical,path=mmu.tables.walk(reader,self.regs['ttbr1_el1'if pc>>63 else'ttbr0_el1'],pc)
   assert physical is not None and reader.read(physical,n)==self.main_words[pc]
   self.pac_fetches.append(dict(pc=pc,physical=physical,word=reader.read(physical,n).hex(),path=path))
  self.cpu.hook_add(uc.UC_HOOK_CODE,code)
 def write_physical(self,address,data):
  """Commit to this C recipient and its CPU backing, including raw DT pages.

  Mapping a CPU API page grants no guest bytes: LoaderBacking remains the
  authority for every data access and produced-root walk. Only known raw or
  independently produced bytes initialize the new physical page.
  """
  reader=self.main_reader;assert reader is not None;data=bytes(data);reader._bounds(address,len(data))
  if not data:return
  try:
   for page in range(address&~0xfff,((address+len(data)-1)&~0xfff)+1,0x1000):
    if page in self.main_physical_pages:continue
    if not any(lo<=page and page+0xfff<=hi for lo,hi,_ in self.cpu.mem_regions()):self.cpu.mem_map(page,0x1000)
    for at in range(page,page+0x1000,8):
     try:raw=reader.read(at,8)
     except Unbacked:
      for j in range(8):
       try:raw=reader.read(at+j,1)
       except Unbacked:continue
       self.cpu.mem_write(at+j,raw)
     else:self.cpu.mem_write(at,raw)
    self.main_physical_pages.add(page)
   self.cpu.mem_write(address,data)
  except uc.UcError as error:raise Unbacked(address,len(data),'software CPU physical backing unavailable: '+str(error))from error
  reader.write(address,data)
 def pac(self,kind,pc,target,modifier):
  assert self.main_reader is not None and kind in(16,17)
  assert all(self.cpu.cpr_read(*enc)==self.regs[name]for name,enc in mmu.prior.KEY_ENCODINGS.items())
  if kind==17:
   assert self.main_decoded[pc][0]=='pacibsp';self.cpu.reg_write(rid(30),target);self.cpu.reg_write(A.UC_ARM64_REG_SP,modifier)
   self.cpu.emu_start(pc,0,count=1);value=self.cpu.reg_read(rid(30))
  else:
   assert self.main_decoded[pc][0]=='pacia1716';self.cpu.reg_write(rid(17),target);self.cpu.reg_write(rid(16),modifier)
   self.cpu.emu_start(pc,0,count=1);value=self.cpu.reg_read(rid(17))
  self.pac_events.append(dict(kind=kind,pc=pc,word=int.from_bytes(self.main_words[pc],'little'),operand=target,modifier=modifier,value=value,execution='actual original Unicorn PAuth instruction'))
  return value

def original(c,parent,out,resume=None):
 reader=LoaderBacking(c['plan'])
 for span in (resume or parent)['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
 f=copy.deepcopy(parent['frame']);regs=parent['architecture']['registers'];w,d,_=bind(c)
 if resume:
  stopped=resume['strict_before_frame'];f.update(stopped)
  f['PSTATE']=(parent['frame']['PSTATE']&~(15<<28))|(stopped['nzcv']<<28)
  f['standard_pauth_keys']=resume['standard_pauth_keys']
 u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);u.ctl_set_tlb_mode(uc.UC_TLB_CPU)
 # These are this original's own saved predecessor outputs, never C inputs.
 pp=load(Q/'sptm-entry-pauth/cold-source-ready-target.json.gz')['frame']
 u.cpr_write(3,6,1,1,0,pp['backend_SCR_EL3']);u.cpr_write(3,4,1,1,0,pp['backend_HCR_EL2'])
 for name,enc in {'tcr_el1':(3,0,2,0,2),'ttbr0_el1':(3,0,2,0,0),'ttbr1_el1':(3,0,2,0,1),'mair_el1':(3,0,10,2,0),'sctlr_el1':(3,0,1,0,0)}.items():u.cpr_write(*enc,regs[name])
 for name,enc in mmu.prior.KEY_ENCODINGS.items():u.cpr_write(*enc,f['standard_pauth_keys'][name])
 u.reg_write(A.UC_ARM64_REG_PSTATE,f['PSTATE'])
 for j,value in enumerate(f['x']):u.reg_write(rid(j),value)
 u.reg_write(A.UC_ARM64_REG_SP,f['sp']);u.reg_write(A.UC_ARM64_REG_PC,f['pc'])
 imagebase=c['image_load_base'];size=c['plan']['images']['SPTM']['image_size'];u.mem_map(imagebase,size);u.mem_write(imagebase,reader.read(imagebase,size))
 accesses=copy.deepcopy(resume['accesses'])if resume else[];translated=copy.deepcopy(resume['translated_accesses'])if resume else[]
 events=copy.deepcopy(resume['architecture_events'])if resume else[];trace=list(resume['trace'])if resume else[]
 fetches=copy.deepcopy(resume['fetches'][:len(trace)])if resume else[];strict=[];pending=[];invalid=[];before=None;beat=0
 reused=len(trace)
 cs=main.image.vr.Cs(main.image.vr.CS_ARCH_ARM64,main.image.vr.CS_MODE_ARM);cs.detail=True
 instructions={pc:next(cs.disasm(word,pc))for pc,word in w.items()}
 def frame():return dict(x=[u.reg_read(rid(j))for j in range(31)],sp=u.reg_read(A.UC_ARM64_REG_SP),pc=u.reg_read(A.UC_ARM64_REG_PC),nzcv=u.reg_read(A.UC_ARM64_REG_NZCV)>>28,
  q=b''.join(u.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32)).hex())
 def translate(a):
  physical,path=mmu.tables.walk(reader,regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
  if physical is None:raise Unbacked(a,8,'actual produced page-table entry missing')
  return physical,path
 class Fault(Exception):pass
 def hook(_,access,a,n,value,user):
  nonlocal beat
  pc=u.reg_read(A.UC_ARM64_REG_PC)
  try:
   # UC_TLB_CPU memory hooks report physical address. Recover the effective
   # VA solely as trace annotation from the bound instruction's memory operand,
   # then prove the actual CPU PA against this recipient's real page tables.
   inst=instructions[pc];operands=[op.mem for op in inst.operands if op.type==3];assert len(operands)==1
   mem=operands[0];assert not mem.index;name=inst.reg_name(mem.base)
   start=u.reg_read(A.UC_ARM64_REG_SP)if name=='sp'else u.reg_read(rid(int(name[1:])))
   virtual=(start+mem.disp+beat)&M;beat+=n;physical,path=translate(virtual);assert physical==a,(hex(pc),hex(virtual),hex(physical),hex(a))
   if access==uc.UC_MEM_READ:data=reader.read(a,n);assert bytes(u.mem_read(a,n))==data;mode='r'
   else:data=(value&((1<<(8*n))-1)).to_bytes(n,'little');reader.write(a,data);mode='w'
   accesses.append([mode,pc,virtual,n,data.hex()]);translated.append(dict(mode=mode,pc=pc,VA=virtual,PA=a,bytes=n,path=path))
  except Unbacked as error:strict.append([1 if access==uc.UC_MEM_READ else 2,pc,a,n,str(error)]);raise Fault()
 def code(_,pc,n,user):
  physical,path=translate(pc);assert reader.read(physical,n)==w[pc]
  fetches.append(dict(pc=pc,physical=physical,word=reader.read(physical,n).hex(),path=path))
 def bad(_,kind,a,n,value,user):invalid.append(dict(kind=kind,pc=u.reg_read(A.UC_ARM64_REG_PC),address=a,width=n));return False
 u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,hook);u.hook_add(uc.UC_HOOK_CODE,code);u.hook_add(uc.UC_HOOK_MEM_INVALID,bad)
 initial=copy.deepcopy(resume['initial_frame'])if resume else frame();boundary=base(c)+0x73670
 for _ in range(200000):
  pc=u.reg_read(A.UC_ARM64_REG_PC)
  if pc==boundary:break
  if pc not in w:
   strict.append([4,pc,pc,0]);pending.append(dict(pc=main.oracle.original_callsite(trace,d,u.reg_read(rid(30))),target=pc,return_pc=u.reg_read(rid(30)),arguments=[u.reg_read(rid(j))for j in range(8)]));break
  before=frame();op=d[pc][0];event=None;beat=0
  if op in('pacibsp','pacia1716'):
   kind=17 if op=='pacibsp'else 16;target=u.reg_read(rid(30 if kind==17 else 17));modifier=u.reg_read(A.UC_ARM64_REG_SP)if kind==17 else u.reg_read(rid(16))
   event=dict(kind=kind,pc=pc,word=int.from_bytes(w[pc],'little'),operand=target,modifier=modifier,execution='actual original Unicorn PAuth instruction')
  try:u.emu_start(pc,0,count=1)
  except Fault:break
  except uc.UcError as error:
   compressed(out/'MMU-main-Unicorn-failure.json.gz',dict(error=str(error),pc=pc,frame=frame(),strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses));raise
  trace.append(pc)
  if event:event['value']=u.reg_read(rid(30 if event['kind']==17 else 17));events.append(event)
 else:raise RuntimeError('main finite scope exhausted')
 result=dict(status=strict[0][0]if strict else 0,stop=u.reg_read(A.UC_ARM64_REG_PC),strict=strict,pending=pending,initial_frame=initial,frame=frame(),strict_before_frame=before,
  instructions=len(trace),trace=trace,accesses=accesses,translated_accesses=translated,fetches=fetches,architecture_events=events,
  newly_executed_words=len(trace)-reused,reused_current_scope_words=reused,
  standard_pauth_keys={name:u.cpr_read(*enc)for name,enc in mmu.prior.KEY_ENCODINGS.items()},overlays=reader.state()['overlays'],
  original_parent=str(Q/'sptm-entry-mmu/community-shadow-target.json.gz'),same_original_ancestor=True,MMU_enabled=bool(u.cpr_read(3,0,1,0,0)&1),high_VA_alias_installed=False)
 reader.close();return result

def bindlib(lib):
 main.bindlib(lib);lib.vm_sptm_main_fixups_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,Invoke,C.c_void_p,C.POINTER(Result)];return lib

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True);units=['sptm_main_entry.c','sptm_main_fixups.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  path=out/name
  if not path.exists():path.write_bytes((HERE/name).read_bytes())
  assert path.read_bytes()==(HERE/name).read_bytes(),'changed C/header requires new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))

def reference(lib,c,tp,pp,parent_library,*,continuation=None,domain_type=Domain):
 def run_main(ctx):
  reader=ctx['reader'];domain=ctx['domain'];domain.prepare_main(reader);accesses=[];translated=[];strict=[];calls=[];errors=[]
  def translate(a,n,pc,mode):
   physical,path=mmu.tables.walk(reader,domain.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
   if physical is None:raise Unbacked(a,n,'actual C-produced page-table entry missing')
   translated.append(dict(mode=mode,pc=pc,VA=a,PA=physical,bytes=n,path=path));return physical
  @Read
  def read(_,pc,a,n,out):
   try:physical=translate(a,n,pc,'r');data=reader.read(physical,n)
   except Unbacked as error:strict.append([1,pc,a,n,str(error)]);return 0
   out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
  @Write
  def write(_,pc,a,n,v):
   try:
    physical=translate(a,n,pc,'w');data=(v&((1<<(8*n))-1)).to_bytes(n,'little');domain.write_physical(physical,data)
   except Unbacked as error:strict.append([2,pc,a,n,str(error)]);return 0
   accesses.append(['w',pc,a,n,data.hex()]);return 1
  @Action
  def action(_,kind,pc,operand,out):
   try:out[0]=domain.pac(kind,pc,operand,out[0]);return 1
   except Exception as error:errors.append(str(error));strict.append([3,pc,int.from_bytes(domain.main_words[pc],'little'),0]);return 0
  @Invoke
  def invoke(_,p,out):
   q=p.contents;calls.append(main.image.vr.pl.serial(q));out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target;return 0
  bus=Bus(None,read,read,write,action);r=Result();pr=ctx['result'];x=list(pr.x)
  for n,value in c['main_unused_raw_registers'].items():assert not(pr.defined_mask>>int(n)&1);x[int(n)]=value
  defined=pr.defined_mask|sum(1<<n for n in RAW_UNUSED)|sum(1<<n for n in [1,*range(8,18),29])
  lib.vm_sptm_main_fixups_reference(C.byref(bus),pr.pc,(U*31)(*x),pr.sp,pr.nzcv>>28,invoke,None,C.byref(r))
  if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
  data=dict(result=main.image.vr.pl.serial(r),defined_mask=defined,strict=strict,calls=calls,errors=errors,
   accesses=accesses,translated_accesses=translated,architecture_events=domain.pac_events,PAuth_fetches=domain.pac_fetches,
   actual_C_prefix_key_writes=domain.key_events,standard_pauth_keys={name:domain.cpu.cpr_read(*enc)for name,enc in mmu.prior.KEY_ENCODINGS.items()},
   overlays=reader.state()['overlays'],target_RAM_or_Frame_imported=False)
  data=copy.deepcopy(data)
  if continuation is not None:
   data['continuation']=continuation(dict(ctx,main_bus=bus,main_result=r,main_defined_mask=defined,
    main_callbacks=(read,write,action,invoke),main_accesses=accesses,main_strict=strict))
  return data
 return mmu.reference(parent_library,c,tp,pp,continuation=run_main,domain_type=domain_type)

def compare(c,t,g,out):
 got=g['continuation'];r=got['result'];errors=list(got['errors']);difference={}
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(got['accesses'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));difference=dict(index=j,original=ta[max(0,j-2):j+7],C=ga[max(0,j-2):j+7],counts=[len(ta),len(ga)]);errors.append('all ordered accesses')
 if t['overlays']!=got['overlays']:errors.append('entire mutable physical RAM overlays')
 if t['strict']!=got['strict']or t['status']!=r['status']or t['stop']!=r['stop']:errors.append('strict/boundary')
 f=t['frame'];wrong=[n for n in range(31)if got['defined_mask']>>n&1 and f['x'][n]!=r['x'][n]]
 if wrong:errors.append('all defined GPRs '+str(wrong))
 if(f['sp'],f['pc'],f['nzcv'])!=(r['sp'],r['pc'],r['nzcv']):errors.append('SP/PC/NZCV')
 if f['q']!=bytes(512).hex():errors.append('SIMD untouched')
 if t['architecture_events']!=got['architecture_events']:errors.append('genuine PAuth instruction events')
 if t['standard_pauth_keys']!=got['standard_pauth_keys']:errors.append('independently produced key bank')
 if t['translated_accesses']!=got['translated_accesses']:errors.append('own-root VA/PA walk proof')
 authpc={base(c)+0x73638,base(c)+0x73850}
 if[e for e in t['fetches']if e['pc']in authpc]!=got['PAuth_fetches']:errors.append('independent CPU PAuth fetch translation')
 if(r['nodes'],r['fixed'],r['authenticated'],r['chain_count'],r['stop'])!=(438,438,254,1,base(c)+0x73670):errors.append('complete438 inventory')
 if got['calls']or t['pending']:errors.append('pending call')
 auth=[e for e in t['architecture_events']if e['kind']==16]
 if len(auth)!=254 or not all(e['operand']!=e['value']for e in auth):errors.append('nonidentity actual PACIA')
 if len(got['actual_C_prefix_key_writes'])!=10:errors.append('ten actual C-producer standard key MSRs')
 rows=[]
 for node in main.inventory()['nodes']:
  address=base(c)+node['address']-main.B;writes=[(pc,data)for mode,pc,a,n,data in ta if mode=='w'and a==address and n==8]
  rows.append(dict(address=address,raw=node['raw'],authenticated=node['authenticated'],writes=writes))
 if any(len(row['writes'])!=1 for row in rows):errors.append('actual write for each438 source nodes')
 save(out/'all438-produced-slots.json',dict(rows=rows))
 save(out/'difference.json',dict(errors=errors,accesses=difference,wrong_GPRs=wrong,compared_mask=got['defined_mask'],target_frame=f,C_result=r))
 return dict(status='FAIL'if errors else'PASS_MMU_MAIN_FULL438_FIXUPS',errors=errors,new_original_words=t['instructions'],actual_Unicorn_words=t['instructions'],
  original_nodes=r['nodes'],fixed=r['fixed'],authenticated=r['authenticated'],architecture_actions=len(auth)+1,ordered_accesses=len(ta),
  mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),stop=hex(t['stop']),defined_GPR_mask=got['defined_mask'],
  excluded_unconsumed_incidental_volatile_GPRs=[n for n in range(31)if not(got['defined_mask']>>n&1)],
  same_ancestor_source_loader=True,C_raw_producers_executed_once=True,target_state_imported_into_C=False,
  actual_CPU_MMU_translation=True,high_VA_alias_installed=False,native_boot_admission=False)

def main_cli():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Q/'sptm-entry-mmu');p.add_argument('--output',type=Path,default=Q/'sptm-main-fixups')
 p.add_argument('--reference-name',default='C-live');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment-live.json').exists():save(out/'experiment-live.json',dict(
  hypothesis='actual saved same-loader MMU ancestor and independently recomputed live C ancestor feed the whole438-node main loop with real PAuth CPU instructions',
  expected='all438 raw nodes rewritten once including254 authenticated nodes; true UC_TLB_CPU fetch/data translations and complete mutable RAM/defined Frame equal through73670',
  reject='target bank/RAM/Frame into C, highVA alias, identity/strip signing, missing raw unused caller GPRs, failed access/Frame/root proof or old guest scope rerun',
  standalone_attempt='first highVA MMU-off attempt stopped before any retired word; preserved separately, replaced by the actual root-produced ancestor'))
 c=fixture(a.parent);ip=out/'input-live.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c;stages,proof=prefix_proof(c,a.parent,out);w,d,source=bind(c)
 if not(out/'source-live.json').exists():save(out/'source-live.json',source)
 old=out/'target-live.json.gz';tp=out/'target-live-v2.json.gz'
 if not(out/'experiment-access-v2.json').exists():save(out/'experiment-access-v2.json',dict(
  hypothesis='UC_TLB_CPU data hooks expose actual PA, while the memory operand gives the corresponding VA; compare the CPU PA with the real produced-root walk',
  previous='first2 retired words reached firstSTP; old oracle mistakenly walked the already-physical hook address',
  expected='resume saved strict-before73640 Frame without rerunning PACIBSP/SUB; all438 nodes then match independently translated C accesses',
  reject='actual CPU physical address differs from own-root walk, imported C target output, or replay of the saved2 words'))
 if not tp.exists():compressed(tp,original(c,stages[-1],out,resume=load(old)if old.exists()else None))
 t=load(tp)
 if a.targets_only:print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;lib=build(co);parentlib=mmu.build(co/'ancestor');own=fixture(a.parent);assert own==load(ip)
 cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,own,stages[0],stages[2],parentlib))
 result=compare(own,t,load(cp),co);result['reused_prefix_words']=proof['retired_words_register_read_write_proof'];save(co/'checks.json',result)
 if not result['errors']:save(out/'checks.json',result)
 print(result);assert not result['errors'],result['errors']
if __name__=='__main__':main_cli()
