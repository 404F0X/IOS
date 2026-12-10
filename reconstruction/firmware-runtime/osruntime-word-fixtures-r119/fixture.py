"""Isolated TEST-ONLY constructor; frozen production instruction bodies shared."""
from pathlib import Path
import sys,json
from dataclasses import dataclass
P=Path(__file__).resolve().parent.parent/'osruntime-full-body-r114'
sys.path.insert(0,str(P))
from entry import EntryContext,INSTRUCTIONS
from approved import validate,SelectedStore
from state import RoutineInputs,SoftwareProfile
@dataclass(frozen=True)
class SoftwareWordFixtureProfile:
 receipt:str
 pc:int
 word:int
 family:str
 capture_failure:bool=False
@dataclass(frozen=True)
class Region:
 va:int
 pa:int
 data:bytes
 permissions:str
@dataclass(frozen=True)
class FixtureToken:
 owner:object
 payload:tuple
_BRANDS={}
def new_store(name,regions):
 if type(name)is not str or not name.startswith('NONPRODUCTION:R119:') or type(regions)is not tuple or not regions:raise ValueError('explicit fresh fixture resources')
 if any(type(r)is not Region or type(r.data)is not bytes or type(r.va)is not int or type(r.pa)is not int or type(r.permissions)is not str or not 0<=r.va<1<<64 or not 0<=r.pa<1<<64 or r.permissions not in ('r','rw') for r in regions):raise ValueError('resource declaration')
 store=SelectedStore(owner=name,capacity=4096)
 for r in regions:
  store.reserve(r.pa,len(r.data),'NONPRODUCTION:R119:declared-bytes',r.data)
  store.alias('fixture',r.va,r.pa,len(r.data),r.permissions,'NONPRODUCTION:R119:declared-alias',7)
 store.admit([('entry',3)],direct_writers_excluded=True)
 _BRANDS[id(store)]=(store,name,tuple((b,bytes(d)) for b,d in store.regions.items()),tuple(store.aliases))
 return store
class SoftwareWordContext(EntryContext):
 """Never a production caller or issued continuation. Cooperative isolation."""
 def __init__(self,i,fixture_profile):
  if type(self)is not SoftwareWordContext or type(fixture_profile)is not SoftwareWordFixtureProfile:raise ValueError('exact test-only constructor')
  p=fixture_profile
  if type(p.receipt)is not str or not p.receipt.startswith('NONPRODUCTION:R119:') or type(p.capture_failure)is not bool:raise ValueError('test-only receipt')
  if type(p.pc)is not int or type(p.word)is not int or type(p.family)is not str or not 0<=p.pc<1<<64 or not 0<=p.word<1<<32:raise ValueError('source-bound field shapes')
  row=INSTRUCTIONS.get(p.pc)
  if p.pc<0xfffffe000802be20 or row is None or row['word']!=p.word or row['handler']!=p.family:raise ValueError('exact source-bound word/family')
  validate(i,RoutineInputs,SoftwareProfile,SoftwareWordContext)
  s=i.store;brand=_BRANDS.get(id(s))
  if brand is None or brand[0]is not s or brand[1]!=i.owner or i.domain!='fixture' or i.pe!=3 or i.mapping_generation!=7:raise ValueError('fresh fixture authority')
  if not i.caller_receipt.startswith('NONPRODUCTION:R119:') or s.contexts or s.sessions:raise ValueError('not a production/live resource')
  if brand[2]!=tuple((b,bytes(d)) for b,d in s.regions.items()) or brand[3]!=tuple(s.aliases):raise ValueError('fresh declaration changed')
  if i.frame800.pc!=p.pc or i.frame800.sp%16 or i.frame800.nzcv>15:raise ValueError('declared isolated frame')
  self.i=i;self.frame=i.frame800;self.entry_sp=self.frame.sp;self.entry_lr=self.frame.x[30];self.phase='idle';self.beat=0;self.poisoned=False;self.issued=[]
  self.fixture_profile=p;self._fixture_only=True;self._tokens=[]
  s.contexts.append(self);del _BRANDS[id(s)]
 def capture(self):
  if self.fixture_profile.capture_failure:raise RuntimeError('NONPRODUCTION:R119:capture-failure')
  raw=EntryContext.capture(self);token=FixtureToken(self,raw);self._tokens.append(token);return token
 def retain(self,token):
  if type(token)is not FixtureToken or token.owner is not self or not any(token is t for t in self._tokens):raise ValueError('foreign/test-only token')
  # Retained observation only, never rewind/issued production continuation.
  return self
 def restore(self,checkpoint):raise ValueError('fixture tokens never production continuations; rewind unsupported')


