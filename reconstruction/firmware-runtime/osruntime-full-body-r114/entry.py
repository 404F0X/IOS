"""Exact actual-entry prefix. No caller/resource synthesis or legacy fallback."""
import ctypes as C,json
from pathlib import Path
from copy import deepcopy
from state import *
from approved import validate
D=Path(__file__).resolve().parent
WORDS={int(k):v for k,v in json.loads((D/'target.json').read_text()).items()}
INSTRUCTIONS={int(k):v for k,v in json.loads((D/'instructions.json').read_text()).items()}
BASE=0xfffffe000802bd98
MASK=(1<<64)-1
class EntryContext:
 def __init__(self,i:RoutineInputs):
  validate(i,RoutineInputs,SoftwareProfile,EntryContext)
  if not isinstance(i,RoutineInputs) or not isinstance(i.profile,SoftwareProfile):raise ValueError('typed explicit inputs')
  if C.sizeof(i.frame800)!=800 or i.frame800.pc!=BASE or i.frame800.sp%16:raise ValueError('actual entry Frame800')
  if not all((i.owner,i.domain,i.caller_receipt,i.pe,i.profile.receipt,i.frame800.sp,i.frame800.x[30],i.frame800.x[0],i.frame800.x[1])):raise ValueError('entry/caller resource identity')
  if i.arch.pac is not i.software_pac or set(i.software_pac.keys)!=set(('ia','ib','da','db')):raise ValueError('actual PAC/Arch producer')
  if any(type(v)!=int or not 0<=v<1<<32 for v in (i.fpcr,i.fpsr)) or i.frame800.nzcv>15:raise ValueError('FP/NZCV producer')
  if i.store.owner!=i.owner or not i.store.live or ('entry',i.pe) not in i.store.writers:raise ValueError('same admitted PA owner/writer')
  self.i=i;self.frame=i.frame800;self.entry_sp=self.frame.sp;self.entry_lr=self.frame.x[30];self.phase='idle';self.beat=0;self.poisoned=False;self.issued=[]
  if any(c.i.pe==i.pe for c in i.store.contexts):raise ValueError('duplicate PE context')
  i.store.contexts.append(self)
 def read(self,va,width):
  return int.from_bytes(self.i.store.typed_read(self.i.domain,va,width,('entry',self.i.pe),self.i.mapping_generation),'little')
 def write(self,va,value,width):
  self.i.store.typed_write(self.i.domain,va,(value% (1<<(width*8))).to_bytes(width,'little'),('entry',self.i.pe),self.i.mapping_generation)
 def cmp(self,a,b,bits=32):
  mask=(1<<bits)-1;a&=mask;b&=mask;r=(a-b)&mask;sign=1<<(bits-1)
  self.frame.nzcv=(8 if r&sign else 0)|(4 if r==0 else 0)|(2 if a>=b else 0)|(1 if (a^b)&(a^r)&sign else 0)
 def step(self,word):
  with self.i.store.lock:
   f=self.frame;x=f.x;pc=f.pc;o=pc-BASE;s=self.i.store
   if self.poisoned or s.poisoned:return Fault(pc,self.phase,'poisoned; no replay')
   if WORDS.get(pc)!=word:return NeedProvider(pc,word,'exact-word',(),self.phase)
   if not 0<=o<=0x84:return NeedProvider(pc,word,'CASA' if o==0x88 else 'outside-entry-prefix',(),self.phase)
   if len(s.journal)+8>s.capacity:return NeedProvider(pc,word,'journal-capacity',(),self.phase)
   if o in range(8,0x20,4) and self.i.profile.pair_policy!='software-ordered-8byte-beats-retain-completed':return NeedProvider(pc,word,'NeedPolicy-pair',(),self.phase)
   if o in (0x30,0x38,0x40,0x64,0x74) and self.i.profile.ordinary_policy!='software-aligned-all-or-none-beat':return NeedProvider(pc,word,'NeedPolicy-memory',(),self.phase)
   nextpc=pc+4
   try:
    if self.phase=='idle':s.journal.append(('instruction-before',pc,word));self.phase='execute'
    if o==0:x[30]=self.i.software_pac.sign(x[30],f.sp,'ib')
    elif o==4:f.sp=(f.sp-0xa0)&MASK
    elif o in range(8,0x20,4):
     pair=(o-8)//4;reg=28-pair*2;reg=29 if pair==5 else reg
     # Actual pairs x28/x27 .. x20/x19, then x29/signed x30.
     regs=(reg,30 if pair==5 else reg-1);address=f.sp+0x40+pair*16
     while self.beat<2:
      self.phase='pair-beat-'+str(self.beat);self.write(address+self.beat*8,x[regs[self.beat]],8);self.beat+=1
    elif o==0x20:x[29]=(f.sp+0x90)&MASK
    elif o in (0x24,0x28,0x2c):x[{0x24:20,0x28:21,0x2c:23}[o]]=x[{0x24:2,0x28:1,0x2c:0}[o]]
    elif o==0x30:x[26]=self.read(x[1]+0x4a0,4)
    elif o==0x34:nextpc=BASE+0x44 if x[2]&0xffffffff else nextpc
    elif o==0x38:x[8]=self.read(x[21]+0x1a8,4)
    elif o==0x3c:x[8]=(x[8]+1)&0xffffffff
    elif o==0x40:self.write(x[21]+0x1a8,x[8],4)
    elif o==0x44:x[19]=0
    elif o==0x48:x[22]=(x[23]+8)&MASK
    elif o==0x4c:x[27]=0x2007
    elif o==0x50:x[27]=0xf0fe2007
    elif o==0x54:x[28]=0x10000000
    elif o==0x58:
     if 'tpidr_el1' not in self.i.arch.registers:raise MissingResource('TPIDR_EL1')
     x[24]=self.i.arch.registers['tpidr_el1']
    elif o==0x5c:x[25]=0xfffffe000ab48000
    elif o==0x60:x[25]=(x[25]+0x80)&MASK
    elif o==0x64:x[8]=self.read(x[22],8)
    elif o==0x68:x[9]=x[8]&0xfffffff
    elif o==0x6c:self.cmp(x[9],x[26])
    elif o==0x70:nextpc=0xfffffe000802c3e8 if f.nzcv&4 else nextpc
    elif o==0x74:x[10]=self.read(x[23]+3,1)
    elif o==0x78:self.cmp(x[10],0x22)
    elif o==0x7c:
     if f.nzcv&4:self.cmp(x[8],x[27])
     else:f.nzcv=4
    elif o==0x80:nextpc=0xfffffe000802c3f4 if f.nzcv&4 else nextpc
    elif o==0x84:nextpc=0xfffffe000802be30 if x[8] else nextpc
    else:raise AssertionError('unimplemented admitted prefix')
   except (MissingResource,NeedPolicy) as exc:return NeedProvider(pc,word,str(exc),(),self.phase)
   except BaseException as exc:
    self.poisoned=True;return Fault(pc,self.phase,type(exc).__name__)
   s.journal.append(('instruction-committed',pc,nextpc));f.pc=nextpc;self.phase='idle';self.beat=0
   return Committed(pc,nextpc)
 def capture(self):
  with self.i.store.lock:
   s=self.i.store
   cp=(self,tuple((c,bytes(c.frame),c.i.fpcr,c.i.fpsr,deepcopy(c.i.software_pac.keys),deepcopy(c.i.software_pac.tokens),deepcopy(c.i.arch.registers),c.phase,c.beat,c.poisoned) for c in s.contexts),deepcopy(s.regions),deepcopy(s.availability),deepcopy(s.provenance),tuple(s.aliases),deepcopy(s.history),deepcopy(s.journal),tuple((k,bytes(v.state)) for k,v in s.sessions.items()))
   self.issued.append(cp);return cp
 def step_and_capture(self,word):
  with self.i.store.lock:
   r=self.step(word)
   try:return r,self.capture()
   except BaseException:
    self.poisoned=True;raise
 def restore(self,checkpoint):raise NeedPolicy('shared rewind unsupported; retain issued live continuation')



 # Extended local body uses the same typed context/store/lock as prefix34.
 prefix_step=step
 def step(self,word):
  from local import execute
  with self.i.store.lock:
   pc=self.frame.pc
   if pc<BASE+0x88:return self.prefix_step(word)
   row=INSTRUCTIONS.get(pc)
   if row is None or row['word']!=word:return NeedProvider(pc,word,'exact-word',(),self.phase)
   if self.poisoned or self.i.store.poisoned:return Fault(pc,self.phase,'poisoned; no replay')
   if row['handler'].startswith('provider:'):
    return NeedProvider(pc,word,row['handler'][9:],(row['operands'],'full inherited Frame/PA/PAC/Arch/PE/caller effect contract'),self.phase)
   if len(self.i.store.journal)+12>self.i.store.capacity:return NeedProvider(pc,word,'journal-capacity',(),self.phase)
   try:
    # execute itself checks memory policies before its first data effect;
    # completed memory beats remain phase-addressed on missing resources.
    if self.phase=='idle':
     self.i.store.journal.append(('instruction-before',pc,word));self.phase='execute'
    result=execute(self,row)
   except (MissingResource,NeedPolicy) as exc:return NeedProvider(pc,word,str(exc),(),self.phase)
   except BaseException as exc:
    self.poisoned=True;return Fault(pc,self.phase,type(exc).__name__)
   nextpc=result.destination if isinstance(result,TerminalReturn) else result
   self.i.store.journal.append(('instruction-committed',pc,nextpc));self.frame.pc=nextpc;self.phase='idle';self.beat=0
   return result if isinstance(result,TerminalReturn) else Committed(pc,nextpc)


