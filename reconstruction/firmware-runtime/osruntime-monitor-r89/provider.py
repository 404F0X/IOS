"""Serialized PA owner. All choices are named fixture choices, never M4 evidence."""
from dataclasses import dataclass
import threading
from semantic import *
from profile import *
@dataclass(frozen=True)
class TargetPolicy:
 receipt: str
 space: int
 mappings: tuple
 failed_check: bool
 endorsed_status: int
 fault: str
 coverage: frozenset
 context_rule: str
 execution: ExecutionProfile | None = None
 def __post_init__(self):
  if not self.receipt or self.space<=0 or self.endorsed_status not in (0,1) or self.fault not in ('none','translation','tag','physical','partial') or self.context_rule!='exception-return-clear':raise ValueError('incomplete explicit fixture policy')
class Authority:
 def __init__(self,ram):
  self.ram=bytearray(ram);self.lock=threading.RLock();self.sessions={};self.held=False
 def resolve(self,p,va):
  for start,end,pa in p.mappings:
   if start<=va and va+8<=end:return pa+va-start
  raise ValueError('unmapped VA')
 def invalidate(self,actor,pa,size):
  for session in self.sessions.values():
   m=session.state.global_
   if session is not actor and m.kind==2 and m.space==actor.policy.space and m.pa<pa+size and pa<m.pa+m.size:m.kind=1
 def exclusive_write(self,actor,va,value):
  p=actor.policy;o=p.execution.write
  if o.fault==Fault.TRANSLATION:return 3,201
  pa=self.resolve(p,va) if o.pa is None else o.pa
  if pa<0 or pa+8>len(self.ram):return 3,202
  expected=Endorsement(pa,8,p.space,actor.state.pe,actor.state.generation)
  actor._write_status=1
  if actor._endorsement!=expected:
   actor.event(5,22,pa,1,8)
   return 0,0
  actor.event(5,20,pa,value,8);self.invalidate(actor,pa,8)
  if o.fault in (Fault.TAG,Fault.PHYSICAL):return 3,203 if o.fault==Fault.TAG else 204
  self.ram[pa:pa+8]=value.to_bytes(8,'little');actor.event(5,21,pa,value,8)
  actor._write_status=0
  return 0,0
 def write(self,actor,va,value,fault):
  # Ordinary partial writes have no admitted width/beat policy.
  if fault not in ('none','translation','tag','physical'):raise ValueError('unsupported ordinary write policy')
  if fault=='translation':return 3,201
  pa=self.resolve(actor.policy,va)
  if pa<0 or pa+8>len(self.ram):return 3,202
  actor.event(5,20,pa,value,8);self.invalidate(actor,pa,8)
  if fault in ('tag','physical'):return 3,203 if fault=='tag' else 204
  self.ram[pa:pa+8]=value.to_bytes(8,'little');actor.event(5,21,pa,value,8)
  return 0,0
 def external_write(self,actor,va,value,fault):
  """An explicit admitted ordinary writer through this same PA authority."""
  if actor.authority is not self or actor.policy.coverage!=frozenset({'exclusive','external'}):raise ValueError('writer coverage')
  with self.lock:
   if actor.state.effect_count>61:raise ValueError('journal capacity')
   result=self.write(actor,va,value,fault)
   if result[0]:actor.state.poisoned=1
   return result
