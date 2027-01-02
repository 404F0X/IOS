"""R89 phase authority over one physical store; no bytearray shadow."""
import ctypes as C
from copy import deepcopy
from provider import Endorsement, Fault

class StoreAuthority:
 def __init__(self,store,domain,*,owner,generation,binding):
  if not owner or type(generation)!=int:raise ValueError('explicit authority binding')
  if set(binding)!={'source','native','profile','codec'} or not all(binding.values()):raise ValueError('complete source/native/profile/codec binding required')
  self.binding=tuple(sorted(binding.items()))
  self.store=store;self.domain=domain;self.owner=owner;self.generation=generation
  self.lock=store.lock;self.sessions={};self.held=False;self.sequence=0;self.issued=[]
 def contains(self,pa,width):
  try:
   for a in range(pa,pa+width):self.store.locate(a)
   return True
  except KeyError:return False
 def resolve(self,p,va,permission='r'):
  aliases=[a for a in self.store.aliases if a.domain==self.domain and a.va<=va and va+8<=a.va+a.length]
  if not aliases or any(a.generation!=self.generation for a in aliases):raise ValueError('mapping generation/interval')
  try:pas=[self.store.resolve(self.domain,va+i,permission) for i in range(8)]
  except KeyError as exc:raise ValueError('mapping permission') from exc
  if pas!=list(range(pas[0],pas[0]+8)) or not self.contains(pas[0],8):raise ValueError('physical interval')
  return pas[0]
 def read(self,p,va,pa,width):
  if pa!=self.resolve(p,va):raise ValueError('profile PA differs from actual mapping')
  return self.store.read(self.domain,va,width,'r99-exclusive-read')
 def invalidate(self,actor,pa,size):
  for s in self.sessions.values():
   m=s.state.global_
   if s is not actor and m.kind==2 and m.space==actor.policy.space and m.pa<pa+size and pa<m.pa+m.size:m.kind=1
 def exclusive_write(self,actor,va,value):
  o=actor.policy.execution.write
  if o.fault==Fault.TRANSLATION:return 3,201
  pa=self.resolve(actor.policy,va,'w')
  if o.pa is not None and o.pa!=pa:raise ValueError('profile PA mapping')
  actor._write_status=1
  if actor._endorsement!=Endorsement(pa,8,actor.policy.space,actor.state.pe,actor.state.generation):
   actor.event(5,22,pa,1,8);return 0,0
  if len(self.store.journal)+2>self.store.capacity:raise ValueError('journal capacity')
  actor.event(5,20,pa,value,8);self.invalidate(actor,pa,8)
  if o.fault in (Fault.TAG,Fault.PHYSICAL):return 3,203 if o.fault==Fault.TAG else 204
  # Exclusive actor own global is retained, unlike external ordinary writes.
  self.store.write(self.domain,va,value.to_bytes(8,'little'),('r99-exclusive',actor.state.pe))
  actor.event(5,21,pa,value,8);actor._write_status=0
  return 0,0
 def capture(self):
  with self.lock:
   if any(s.state.phase or s.state.poisoned for s in self.sessions.values()):raise ValueError('pending/poisoned continuation')
   self.sequence+=1
   # An issued, in-memory coherent observation; rewind remains unsupported.
   cp=(self,self.owner,self.sequence,self.binding,tuple((k,bytes(s.state)) for k,s in sorted(self.sessions.items())),
       deepcopy(self.store.regions),deepcopy(self.store.availability),deepcopy(self.store.provenance),
       tuple(self.store.aliases),len(self.store.history),deepcopy(self.store.journal))
   self.issued.append(cp)
   return cp
 def restore(self,checkpoint):
  if not any(checkpoint is c for c in self.issued):raise ValueError('foreign or mutated checkpoint')
  raise ValueError('shared restore unsupported; retain persistent continuation')


