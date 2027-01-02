"""Prepared ONLY; fixed stdout-only single-process word oracle runner."""
import sys,json,time,hashlib,struct,copy,re,gc
from pathlib import Path
import importlib.util
_lspec=importlib.util.spec_from_file_location('r142_lifecycle','/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/reconstruction/oracle-cache-lifecycle-r142/lifecycle.py')
_lmodule=importlib.util.module_from_spec(_lspec);_lspec.loader.exec_module(_lmodule)
LIFECYCLE=_lmodule.Lifecycle()
sys.path.insert(0,'/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/reconstruction/firmware-runtime/osruntime-word-fixtures-r119')
sys.path.insert(0,'/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/reconstruction/firmware-runtime/osruntime-word-fixtures-r119/repair-r1')
from fixture import *
from cases import cases_for,declaration
from entry import WORDS
from approved import runtime,engine
from state import RoutineInputs,SoftwareProfile,Committed,NeedProvider,TerminalReturn
import unicorn as U
from unicorn import arm64_const as A
KEYS={k:('NONPRODUCTION:R119:'+k).encode() for k in ('ia','ib','da','db')}

def make_context(spec,row,label,capture_failure=False):
 store=new_store(label,(Region(0x200000,0x80000000,spec['memory'],'rw'),))
 f=runtime.Frame();f.pc=spec['pc'];f.sp=spec['sp'];f.nzcv=spec['nzcv']
 for j,v in enumerate(spec['regs']):f.x[j]=v
 for j in range(32):f.q[j][:]=bytes((j+k)%256 for k in range(16))
 pac=runtime.SoftwarePAC(dict(KEYS));pac.tokens=dict(spec['tokens']);arch=engine.Arch(pac,dict(spec['arch']))
 inputs=RoutineInputs(f,pac,arch,0x400000,1,store,'fixture',label,3,SoftwareProfile(label,'software-ordered-8byte-beats-retain-completed','software-aligned-all-or-none-beat'),7,label)
 return SoftwareWordContext(inputs,SoftwareWordFixtureProfile(label,spec['pc'],row['word'],row['handler'],capture_failure))
def snapshot(c):
 s=c.i.store
 return (bytes(c.frame),c.i.fpcr,c.i.fpsr,dict(c.i.software_pac.keys),dict(c.i.software_pac.tokens),dict(c.i.arch.registers),copy.deepcopy(s.regions),copy.deepcopy(s.availability),copy.deepcopy(s.provenance),tuple(s.aliases),copy.deepcopy(s.history),copy.deepcopy(s.journal),dict(s.sessions),c.phase,c.beat,c.poisoned,tuple(id(x) for x in s.contexts),s.poisoned,tuple(s.writers),s.capacity,len(c.issued),len(c._tokens),c.fixture_profile)
def _compare_word(pc,row,variant,_life):
 spec=declaration(pc,row,variant);label='NONPRODUCTION:R119:'+hex(pc)+':'+variant['id'];c=make_context(spec,row,label)
 if row['handler'].startswith('provider:'):
  before=snapshot(c);result=c.step(row['word']);assert isinstance(result,NeedProvider) and before==snapshot(c)
  return 'provider-noeffect'
 # A distinct declarative initialization, never populated from c output.
 rs=declaration(pc,row,variant);raw=_life.create(U,U.UC_ARCH_ARM64,U.UC_MODE_ARM);raw.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
 
 for code_page in sorted({address&~0xfff for address in WORDS}):raw.mem_map(code_page,0x1000)
 for address,word in WORDS.items():raw.mem_write(address,word.to_bytes(4,'little'))
 raw.mem_map(0x200000,0x4000);raw.mem_write(0x200000,rs['memory'])
 xr=[A.UC_ARM64_REG_X0+j for j in range(29)]+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
 for r,v in zip(xr,rs['regs']):raw.reg_write(r,v)
 raw.reg_write(A.UC_ARM64_REG_SP,rs['sp']);raw.reg_write(A.UC_ARM64_REG_NZCV,rs['nzcv']<<28);raw.reg_write(A.UC_ARM64_REG_FPCR,0x400000);raw.reg_write(A.UC_ARM64_REG_FPSR,1)
 for j in range(32):raw.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes((j+k)%256 for k in range(16)),'little'))
 if not hasattr(A,'UC_ARM64_REG_TPIDR_EL1'):raise RuntimeError('NOT_READY:TPIDR oracle')
 raw.reg_write(A.UC_ARM64_REG_TPIDR_EL1,0x200000)
 writes=[]
 def observe(uc,kind,va,width,value,user):writes.append((va,width,(value+(1<<64) if width==8 and -(1<<63)<=value<0 else value).to_bytes(width,'little').hex()))
 _life.hook(raw,U.UC_HOOK_MEM_WRITE,observe)
 if row['mnemonic'] in ('autibsp','retab'):
  destination=rs['tokens']['ib',rs['sp'],rs['regs'][30]]
  if row['mnemonic']=='autibsp':raw.reg_write(A.UC_ARM64_REG_X30,destination)
  raw.reg_write(A.UC_ARM64_REG_PC,destination if row['mnemonic']=='retab' else pc+4)
 else:raw.emu_start(pc,pc+4,count=1)
 start=len(c.i.store.history);result=c.step(row['word'])
 assert isinstance(result,(Committed,TerminalReturn)),('readable-result',type(result).__name__)
 assert list(c.frame.x)==[raw.reg_read(r) for r in xr],'GPR'
 assert (c.frame.sp,c.frame.pc,c.frame.nzcv<<28)==(raw.reg_read(A.UC_ARM64_REG_SP),raw.reg_read(A.UC_ARM64_REG_PC),raw.reg_read(A.UC_ARM64_REG_NZCV)),'control'
 assert [bytes(q) for q in c.frame.q]==[raw.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little') for j in range(32)],'Q'
 assert (c.i.fpcr,c.i.fpsr)==(raw.reg_read(A.UC_ARM64_REG_FPCR),raw.reg_read(A.UC_ARM64_REG_FPSR)),'FP'
 assert bytes(c.i.store.regions[0x80000000])==bytes(raw.mem_read(0x200000,0x4000)),'PA'
 assert all(c.i.store.availability[0x80000000]) and c.i.software_pac.tokens==spec['tokens'] and c.i.arch.registers=={'tpidr_el1':0x200000}
 actualwrites=[(r[3],r[4],r[6]) for r in c.i.store.history[start:] if r[0]=='write'];assert actualwrites==writes,'writes'
 assert c.phase=='idle' and c.beat==0 and not c.poisoned and not c.i.store.sessions
 return 'software-PAC-oracle' if row['mnemonic'] in ('autibsp','retab') else 'raw4B'
def software_fault_checks(deadline):
 def budget():
  if time.monotonic()>deadline:raise RuntimeError("deadline in software fault checks")
 budget()
 # Independent literal software-policy checks, not hardware abort/PAC proof.
 pc=0xfffffe000802bf34;row=INSTRUCTIONS[pc];spec=declaration(pc,row,cases_for(row)[0])
 c=make_context(spec,row,'NONPRODUCTION:R119:capture-fault',True)
 expected=(spec['regs'][9]-1)&0xffffffff
 try:c.step_and_capture(row['word'])
 except RuntimeError as exc:assert str(exc)=='NONPRODUCTION:R119:capture-failure'
 else:raise AssertionError('capture failure missing')
 assert c.poisoned and c.frame.x[10]==expected and c.frame.pc==pc+4
 budget()
 pc=0xfffffe000802c370;row=INSTRUCTIONS[pc];spec=declaration(pc,row,cases_for(row)[0]);spec['arch']={}
 c=make_context(spec,row,'NONPRODUCTION:R119:missing-TPIDR');before=bytes(c.frame)
 result=c.step(row['word']);assert isinstance(result,NeedProvider) and bytes(c.frame)==before
 budget()
 pc=0xfffffe000802c3e4;row=INSTRUCTIONS[pc];spec=declaration(pc,row,cases_for(row)[0]);spec['tokens']={}
 c=make_context(spec,row,'NONPRODUCTION:R119:auth-fault');before=bytes(c.frame)
 result=c.step(row['word']);assert type(result).__name__=='Fault' and c.poisoned and bytes(c.frame)==before
 budget()
 return ['software-capture-aftercommit-poison','missing-TPIDR','software-PAC-auth-failure']

def compare_word(pc,row,variant):
 return LIFECYCLE.invoke(_compare_word,pc,row,variant)

def main():
 if '--execute-after-root-release' not in sys.argv:raise RuntimeError('NOT_RELEASED')
 if U.__version__!='2.1.4':raise RuntimeError('NOT_READY:Unicorn version')
 deadline=time.monotonic()+30;counts={}
 for pc,row in INSTRUCTIONS.items():
  if row['handler']=='prefix34':continue
  for variant in cases_for(row):
   if time.monotonic()>deadline:raise RuntimeError('deadline')
   try:kind=compare_word(pc,row,variant)
   except BaseException as exc:raise RuntimeError(json.dumps({'pc':hex(pc),'word':hex(row['word']),'variant':variant,'failure':str(exc)[:180]})) from exc
   counts[kind]=counts.get(kind,0)+1
   gc.collect()
 faults=software_fault_checks(deadline)
 print(json.dumps({'oracle_lifecycle':LIFECYCLE.summary(),'software_fault_checks':faults,'scope':'NONPRODUCTION:isolated-sites','counts':counts,'hardwarePAC':'NOT_RUN','partial-abort':'NOT_READY:explicit-software-fault-suite-required'},separators=(',',':')))
if __name__=='__main__':
 try:main()
 except BaseException as exc:
  print(json.dumps({'result':'FAIL_OR_NOT_READY','type':type(exc).__name__,'detail':str(exc)[:512]},separators=(',',':')));raise SystemExit(1)



