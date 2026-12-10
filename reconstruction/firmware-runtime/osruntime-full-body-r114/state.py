from dataclasses import dataclass
from typing import Any
@dataclass(frozen=True)
class RoutineInputs:
 frame800: Any
 software_pac: Any
 arch: Any
 fpcr: int
 fpsr: int
 store: Any
 domain: str
 owner: str
 pe: int
 profile: Any
 mapping_generation: int
 caller_receipt: str
@dataclass(frozen=True)
class SoftwareProfile:
 receipt: str
 pair_policy: str | None
 ordinary_policy: str | None
@dataclass(frozen=True)
class Committed:
 pc:int
 next_pc:int
@dataclass(frozen=True)
class NeedProvider:
 pc:int
 word:int
 kind:str
 args:tuple
 phase:str
@dataclass(frozen=True)
class Fault:
 pc:int
 phase:str
 detail:str
@dataclass(frozen=True)
class TerminalReturn:
 destination:int
class MissingResource(Exception):pass
class NeedPolicy(Exception):pass
