"""Finite cooperating software fixture; no M4 or full MMU claim."""
from dataclasses import dataclass
from enum import Enum
class Fault(Enum):
 NONE='none'
 TRANSLATION='translation'
 TAG='tag'
 PHYSICAL='physical'
@dataclass(frozen=True)
class PhaseOutcome:
 fault: Fault
 pa: int | None
 def validate(self,phase):
  if not isinstance(self.fault,Fault) or (self.pa is not None and (type(self.pa)!=int or self.pa<0 or self.pa%8)):raise ValueError('phase outcome')
  if phase in ('mark','check') and self.fault not in (Fault.NONE,Fault.TRANSLATION):raise ValueError('unsupported phase fault')
@dataclass(frozen=True)
class ExecutionProfile:
 width: int
 endian: str
 descriptor: str
 privilege: str
 acquire: str
 shareability: str
 va_policy: str
 check_order: str
 granule: int
 own_global: str
 features: str
 debug: str
 atomicity: str
 pe: int
 generation: int
 mark: PhaseOutcome
 read: PhaseOutcome
 check: PhaseOutcome
 write: PhaseOutcome
 def validate(self,s):
  if (self.width,self.endian,self.descriptor,self.privilege,self.acquire,self.shareability,self.check_order,self.granule,self.own_global,self.features,self.debug,self.atomicity)!=(64,'little','exclusive-gpr-tagcheck-enabled','current-el','encoding-acqsc','SH','translate-before-local',8,'retained','fixed-preview-base','disabled','all-or-none'):raise ValueError('unsupported execution profile')
  if self.va_policy not in ('disabled','match','false') or self.pe!=s.pe or self.generation!=s.generation:raise ValueError('profile identity/VA')
  for name in ('mark','read','check','write'):
   outcome=getattr(self,name)
   if type(outcome)!=PhaseOutcome:raise ValueError('missing typed phase')
   outcome.validate(name)
@dataclass(frozen=True)
class Endorsement:
 pa: int
 size: int
 space: int
 pe: int
 generation: int
