"""Persistent native sessions with a same-authority, same-identity checkpoint."""
import ctypes as C
import pathlib,re
from semantic import *
from provider import *
D=pathlib.Path(__file__).resolve().parent
WORDS={int(a,16):int(b,16) for a,b in re.findall(r'\{0x([0-9a-f]+)ULL,0x([0-9a-f]+)u\}',(D/'native-build/target.inc').read_text())}
CALLBACK=C.CFUNCTYPE(None,C.POINTER(State),C.POINTER(Request),C.POINTER(Reply))
class NativeSession:
 def __init__(self,lib,authority,policy,state):
  self.lib=lib;self.authority=authority;self.policy=policy;self.state=state;self.expected=identity(state);self.error=None;self._checkpoints=set();self._endorsement=None;self._write_status=1
  if not all(self.expected) or state.abi!=1 or state.size!=C.sizeof(State) or state.local.kind not in (1,2) or state.global_.kind not in (1,2):raise ValueError('incomplete state')
  if state.session in authority.sessions:raise ValueError('duplicate session')
  authority.sessions[state.session]=self
  self.cb=CALLBACK(self.callback)
  lib.r89_python_step.argtypes=[C.POINTER(State),C.c_uint32,CALLBACK];lib.r89_python_step.restype=Result
 def event(self,phase,kind,pa=0,value=0,size=0):
  s=self.state
  if s.effect_count>=64:raise ValueError('journal full before effect')
  s.effects[s.effect_count]=Effect(phase,kind,s.effect_count+1,pa,value,size);s.effect_count+=1
 def callback(self,_,request,out):
  # Always initialize the out pointer before executing Python policy code.
  out[0]=Reply(4,0,0,199)
  try:
   r=request.contents;s=self.state;p=self.policy
   protected=bytes(s.frame)+bytes(s.pac)+bytes(s.arch);ids=identity(s)
   value=0;code=0;diag=0
   if r.phase==1:
    # Validate all policy choices before native enters an instruction phase.
    try:
     if type(p.execution)!=ExecutionProfile:raise ValueError('typed execution profile required')
     p.execution.validate(s)
     if p.fault!='none' or p.endorsed_status!=0:raise ValueError('legacy fault/status is not architectural policy')
     if not self.authority.held or ids!=self.expected or p.coverage!=frozenset({'exclusive','external'}) or s.local.kind==0 or s.global_.kind==0 or s.effect_count>58:raise ValueError('admission')
     if r.pc in (0xfffffe000802bfb8,0xfffffe000802bf20,0xfffffe000802c104,0xfffffe000802bff8):
      va=s.frame.x[(r.word>>5)&31]
      if va%8:raise ValueError('unaligned')
      for name in ('mark','read','check','write'):
       o=getattr(p.execution,name)
       pa=self.authority.resolve(p,va) if o.pa is None else o.pa
       if type(pa)!=int or pa%8 or not 0<=pa<=len(self.authority.ram)-8:raise ValueError('PA type/alignment/range')
    except ValueError:code,diag=1,101
   elif r.phase==2:
    o=p.execution.mark
    if o.fault==Fault.TRANSLATION:self.event(2,10)
    else:
     pa=self.authority.resolve(p,r.va) if o.pa is None else o.pa
     # Source order: shareable global, local, optional VA record.
     for m,kind in ((s.global_,11),(s.local,1)):
      self.event(2,kind,pa,0,8)
      m.kind=2;m.space=p.space;m.pa=pa;m.size=8;m.va=r.va;m.pe=s.pe;m.generation=s.generation;m.attributes=1
   elif r.phase==3:
    o=p.execution.read
    if o.fault!=Fault.NONE:code,diag=3,{Fault.TRANSLATION:211,Fault.TAG:213,Fault.PHYSICAL:214}[o.fault]
    else:
     pa=self.authority.resolve(p,r.va) if o.pa is None else o.pa
     value=int.from_bytes(self.authority.ram[pa:pa+8],'little');self.event(3,2,pa,value,8)
   elif r.phase==4:
    self._endorsement=None;self._write_status=1
    e=p.execution;o=e.check
    if e.va_policy=='false' or (e.va_policy=='match' and s.local.va!=r.va):
     self.event(4,12,0,0,8)
    elif o.fault==Fault.TRANSLATION:code,diag=3,221
    else:
     pa=self.authority.resolve(p,r.va) if o.pa is None else o.pa
     value=int(not p.failed_check and all(m.kind==2 and m.pa==pa and m.space==p.space and m.size==8 and m.pe==s.pe and m.generation==s.generation for m in (s.local,s.global_)))
     self.event(4,3,pa,value,8);s.local.kind=1
     if value:self._endorsement=Endorsement(pa,8,p.space,s.pe,s.generation)
   elif r.phase==5:code,diag=self.authority.exclusive_write(self,r.va,r.value)
   elif r.phase==6:value=self._write_status;self.event(6,4,0,value)
   elif r.phase==7:self.event(7,5);s.local.kind=1
   else:code,diag=1,103
   if protected!=bytes(s.frame)+bytes(s.pac)+bytes(s.arch) or ids!=identity(s):raise ValueError('callback changed protected state')
   out[0]=Reply(code,0,value,diag)
  except BaseException as exc:
   # ctypes cannot propagate even SystemExit/KeyboardInterrupt across C.
   self.error=exc
   if 'protected' in locals() and (protected!=bytes(s.frame)+bytes(s.pac)+bytes(s.arch) or ids!=identity(s)):
    s.poisoned=1
   out[0]=Reply(4,0,0,199)
 def step(self):
  with self.authority.lock:
   self.authority.held=True
   try:return self.lib.r89_python_step(C.byref(self.state),WORDS.get(self.state.frame.pc,0),self.cb)
   finally:self.authority.held=False
 def export(self):
  with self.authority.lock:
   if identity(self.state)!=self.expected or self.state.phase or self.state.poisoned:raise ValueError('invalid capture continuation')
   checkpoint=(self,self.expected,bytes(self.state),bytes(self.authority.ram))
   self._checkpoints.add(checkpoint[1:])
   return checkpoint
 def step_and_capture(self):
  """Capture failure is terminal after a successful native commit; never replay."""
  with self.authority.lock:
   result=self.step()
   if result.code: return result,None
   try:return result,self.export()
   except BaseException as exc:
    self.error=exc;self.state.poisoned=1
    raise
 def restore(self,checkpoint):
  owner,ids,data,ram=checkpoint
  if owner is not self or len(self.authority.sessions)!=1:raise ValueError('foreign or shared-authority restore requires coordinated checkpoint')
  if (ids,data,ram) not in self._checkpoints:raise ValueError('checkpoint not issued by this session or caller-mutated')
  if ids!=self.expected or len(data)!=C.sizeof(State) or len(ram)!=len(self.authority.ram):raise ValueError('foreign checkpoint')
  candidate=State.from_buffer_copy(data)
  if identity(candidate)!=ids or candidate.phase or candidate.poisoned:raise ValueError('pending checkpoint')
  with self.authority.lock:C.memmove(C.addressof(self.state),data,len(data));self.authority.ram[:]=ram


 def exception_return(self, *, policy):
  """Explicit fixed-preview exception return on this native continuation."""
  if policy!='fixed-preview-exception-return-local-clear':
   raise ValueError('unknown exception-return policy')
  with self.authority.lock:
   s=self.state
   if identity(s)!=self.expected or s.phase or s.poisoned:
    raise ValueError('invalid exception-return continuation')
   self.event(7,5)
   s.local.kind=1
 def context_transition(self, *, policy):
  # No source evidence currently supplies another context transition.
  raise ValueError('unsupported context transition; explicit source policy required')
