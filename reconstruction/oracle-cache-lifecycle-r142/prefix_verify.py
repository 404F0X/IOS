"""Prepared single-process verification; execute only after Root release.
No runtime files, subprocesses, threads, timers, downloads or compilation.
"""
import sys,json,hashlib,struct,time,ctypes as C
from pathlib import Path
import importlib.util
_lspec=importlib.util.spec_from_file_location('r142_lifecycle','/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/reconstruction/oracle-cache-lifecycle-r142/lifecycle.py')
_lmodule=importlib.util.module_from_spec(_lspec);_lspec.loader.exec_module(_lmodule)
LIFECYCLE=_lmodule.Lifecycle()
D=Path('/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/reconstruction/firmware-runtime/osruntime-full-body-r114/verification-r1');P=D.parent
sys.path.insert(0,str(P))
from entry import EntryContext,BASE,WORDS
from state import RoutineInputs,SoftwareProfile,Committed,NeedProvider
from approved import runtime,engine,SelectedStore
import unicorn as U
from unicorn import arm64_const as A
DEADLINE=20
KEYS={k:('NONPRODUCTION-R114-MICRO-'+k).encode() for k in ('ia','ib','da','db')}
GEOMETRY=((0x100000,0x80000000),(0x200000,0x80001000),(0x300000,0x80002000))

def initial(mode):
 blocks=[bytes(4096),bytearray(4096),bytearray(4096)]
 blocks[1][0x4a0:0x4a4]=(3).to_bytes(4,'little');blocks[1][0x1a8:0x1ac]=(7).to_bytes(4,'little')
 blocks[2][:4]=(0x22000000).to_bytes(4,'little')
 f=runtime.Frame();f.pc=BASE;f.sp=0x101000;f.nzcv=10
 for j in range(31):f.x[j]=0x11110000+j
 f.x[0]=0x300000;f.x[1]=0x200000;f.x[2]=mode;f.x[30]=0x400000
 for j in range(32):f.q[j][:]=bytes((j+k)%256 for k in range(16))
 return f,[bytes(b) for b in blocks]

def _run_case(mode,deadline,_life):
 # Each side independently consumes the declarative initializer, never peer
 # outputs. No false production caller receipt or later-PC injection.
 f,blocks=initial(mode);store=SelectedStore(owner='nonproduction-micro',capacity=1024)
 for (va,pa),data in zip(GEOMETRY,blocks):
  store.reserve(pa,4096,'nonproduction-initial-bytes',data);store.alias('test',va,pa,4096,'rw','nonproduction-geometry',7)
 store.admit([('entry',3)],direct_writers_excluded=True)
 pac=runtime.SoftwarePAC(dict(KEYS));arch=engine.Arch(pac,{'tpidr_el1':0x200000})
 context=EntryContext(RoutineInputs(f,pac,arch,0x400000,1,store,'test','nonproduction-micro',3,SoftwareProfile('NONPRODUCTION-software-PAC-ordered-pairs','software-ordered-8byte-beats-retain-completed','software-aligned-all-or-none-beat'),7,'NONPRODUCTION:declared-entry-test;NOT-issued-realcaller'))
 rawf,rawblocks=initial(mode);raw=_life.create(U,U.UC_ARCH_ARM64,U.UC_MODE_ARM);raw.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
 raw.mem_map(BASE&~0xfff,0x2000)
 for pc,word in WORDS.items():raw.mem_write(pc,word.to_bytes(4,'little'))
 for (va,pa),data in zip(GEOMETRY,rawblocks):raw.mem_map(va,4096);raw.mem_write(va,data)
 regs=[A.UC_ARM64_REG_X0+j for j in range(29)]+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
 for reg,value in zip(regs,rawf.x):raw.reg_write(reg,value)
 raw.reg_write(A.UC_ARM64_REG_SP,rawf.sp);raw.reg_write(A.UC_ARM64_REG_NZCV,rawf.nzcv<<28)
 raw.reg_write(A.UC_ARM64_REG_FPCR,0x400000);raw.reg_write(A.UC_ARM64_REG_FPSR,1)
 if not hasattr(A,'UC_ARM64_REG_TPIDR_EL1'):raise RuntimeError('NOT_READY: raw TPIDR_EL1 oracle')
 raw.reg_write(A.UC_ARM64_REG_TPIDR_EL1,0x200000)
 for j,q in enumerate(rawf.q):raw.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes(q),'little'))
 raw_writes=[]
 def observe(uc,kind,address,width,value,unused):raw_writes.append((address,width,value.to_bytes(width,'little').hex()))
 _life.hook(raw,U.UC_HOOK_MEM_WRITE,observe)
 expected_tokens={};count=0
 while count<64:
  if time.monotonic()>deadline:raise RuntimeError('deadline')
  pc=f.pc;word=WORDS[pc];before_history=len(store.history);raw_writes.clear()
  if pc==0xfffffe000802be20:
   before=(bytes(f),bytes(store.regions[0x80000000]),list(store.journal),dict(pac.tokens))
   result=context.step(word)
   assert isinstance(result,NeedProvider) and f.pc==pc
   assert before==(bytes(f),bytes(store.regions[0x80000000]),list(store.journal),dict(pac.tokens))
   return {'mode':mode,'steps':count,'stop':hex(pc),'boundary':'CASA NOT_IMPLEMENTED','software_PAC_only':True}
  if pc==BASE:
   # Independent source-equivalent software PAC oracle. NOT ARM hardware PAC.
   pointer=raw.reg_read(A.UC_ARM64_REG_X30);modifier=raw.reg_read(A.UC_ARM64_REG_SP)
   token=int.from_bytes(hashlib.sha256(KEYS['ib']+struct.pack('<QQ',pointer,modifier)+b'ib').digest()[:8],'little')
   expected_tokens['ib',modifier,token]=pointer
   raw.reg_write(A.UC_ARM64_REG_X30,token);raw.reg_write(A.UC_ARM64_REG_PC,pc+4)
  else:
   # timeout=0 omitted: Unicorn timer mode may create a helper thread.
   raw.emu_start(pc,pc+4,count=1)
  result=context.step(word)
  if not isinstance(result,Committed):raise AssertionError(('readable-boundary',hex(pc),type(result).__name__))
  assert list(f.x)==[raw.reg_read(r) for r in regs],('GPR',hex(pc))
  assert (f.sp,f.pc,f.nzcv<<28)==(raw.reg_read(A.UC_ARM64_REG_SP),raw.reg_read(A.UC_ARM64_REG_PC),raw.reg_read(A.UC_ARM64_REG_NZCV)),('control',hex(pc))
  assert [bytes(q) for q in f.q]==[raw.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little') for j in range(32)],('Q',hex(pc))
  assert (context.i.fpcr,context.i.fpsr)==(raw.reg_read(A.UC_ARM64_REG_FPCR),raw.reg_read(A.UC_ARM64_REG_FPSR))
  assert pac.tokens==expected_tokens and pac.keys==KEYS and arch.registers=={'tpidr_el1':0x200000}
  for va,pa in GEOMETRY:
   assert bytes(store.regions[pa])==bytes(raw.mem_read(va,4096)),('PA',hex(pc),hex(pa))
   assert all(store.availability[pa])
  writes=[(row[3],row[4],row[6]) for row in store.history[before_history:] if row[0]=='write']
  assert writes==raw_writes,('write-order/provenance-input',hex(pc))
  assert context.phase=='idle' and context.beat==0 and not context.poisoned and not store.sessions
  count+=1
 raise RuntimeError('instruction budget')

def run_case(mode,deadline):
 return LIFECYCLE.invoke(_run_case,mode,deadline)

def main():
 if '--execute-after-root-release' not in sys.argv:raise RuntimeError('NOT_RELEASED')
 if U.__version__!='2.1.4':raise RuntimeError('NOT_READY: unbound Unicorn version')
 deadline=time.monotonic()+DEADLINE
 cases=[run_case(mode,deadline) for mode in (0,1,2)]
 print(json.dumps({'oracle_lifecycle':LIFECYCLE.summary(),'scope':'NONPRODUCTION-entry-prefix-only','cases':cases,'later337':'NOT_READY: no approved laterword fixture API','hardwarePAC':'NOT_RUN'},separators=(',',':')))
if __name__=='__main__':
 try:main()
 except BaseException as exc:
  print(json.dumps({'result':'FAIL_OR_NOT_READY','type':type(exc).__name__,'detail':str(exc)[:512]},separators=(',',':')))
  raise SystemExit(1)
