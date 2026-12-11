"""Atomic SVC0/ERET bridge over the caller's current MMU architecture bank."""
from __future__ import annotations
import inspect
from pathlib import Path
import sys
import textwrap

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ane_exception.architecture import EL1State
from ane_worker.machine import WorkerState

PROFILE='armv8.0-aarch64-el1t-no-routing'
PROFILE_INPUT='exception_profile'

# As in bootstrap_svc.py: preserve an unknown FAR in the receipt. The actual
# exception transition is the existing implementation, without state changes.
_source=textwrap.dedent(inspect.getsource(EL1State.enter_svc))
_old='far_el1=hex(self.far_el1)'
assert _source.count(_old)==1
_source=_source.replace(_old,'far_el1=None if self.far_el1 is None else hex(self.far_el1)')
_namespace={}
exec(compile(_source,__file__+':existing-SVC-unknown-FAR-receipt','exec'),_namespace)
_enter_svc=_namespace['enter_svc']


class _Banks:
    """Local writes only; neither a WorkerState nor an architecture snapshot."""
    pstate=EL1State.pstate
    capture_active_sp=EL1State.capture_active_sp

    def __init__(self,arch,profile):
        self.values=arch.values
        self.inputs=arch.inputs
        self.writes={}
        self.profile=profile

    def read(self,name):
        if name in self.writes:value=self.writes[name]
        elif name in self.values:value=self.values[name]
        elif name in self.inputs:value=self.inputs[name]
        else:raise KeyError(('current architecture bank missing',name))
        if type(value)is not int or not 0<=value<1<<64:
            raise KeyError(('unknown/invalid current architecture bank',name,value))
        return value

    def __getattr__(self,name):
        if name=='current_el':
            encoded=self.read('currentel')
            if encoded!=4:raise KeyError(('unsupported CurrentEL',encoded))
            return encoded>>2
        if name=='far_el1'and name not in self.values and name not in self.inputs:
            return None
        if name=='far_el1'and self.values.get(name,self.inputs.get(name))is None:
            return None
        if name in ('spsel','daif','sp_el0','sp_el1','elr_el1','spsr_el1','esr_el1','vbar_el1','far_el1'):
            return self.read(name)
        raise AttributeError(name)

    def __setattr__(self,name,value):
        if name=='current_el':self.writes['currentel']=value<<2
        elif name in ('spsel','daif','sp_el0','sp_el1','elr_el1','spsr_el1','esr_el1'):
            self.writes[name]=int(value)
        else:object.__setattr__(self,name,value)


def _transition(arch,frame,word,profile,mnemonic):
    # All checks, receipt formatting and borrowed semantics run on local state.
    # In particular their ValueError paths never escape the KeyError-only ABI.
    try:
        if profile!=PROFILE:raise ValueError('explicit EL1t no-routing exception profile required')
        declared=arch.inputs.get(PROFILE_INPUT)
        if declared is not None and declared!=profile:raise ValueError('conflicting exception profile')
        if not isinstance(arch.values,dict)or not isinstance(arch.inputs,dict)or type(arch.events)is not list:
            raise TypeError('current architecture requires values/inputs dictionaries and events list')
        local=type(frame).from_buffer_copy(bytes(frame))
        banks=_Banks(arch,profile)
        if banks.current_el!=1 or banks.spsel not in (0,1):raise ValueError('unsupported current PSTATE mode')
        if banks.daif&~0x3c0 or not 0<=int(local.nzcv)<=15:raise ValueError('unsupported current PSTATE flags')
        if arch.values.get('sp_current_opaque'):raise KeyError('current SP remains unknown')
        banks.capture_active_sp(local)
        if mnemonic=='svc':receipt=_enter_svc(banks,local,word)
        else:receipt=WorkerState.eret(banks,local,word)
        event=dict(pc=hex(int(frame.pc)),word=hex(word),mnemonic=mnemonic,
            operands='#0'if mnemonic=='svc'else'',value='0x0',
            exception_profile=profile,source='existing EL1State/WorkerState semantics; current Bus banks and Frame',
            transition=receipt,bank_writes={name:hex(value)for name,value in banks.writes.items()})
    except (KeyError,ValueError,TypeError,AttributeError,OverflowError)as exc:
        raise KeyError(('strict runtime trap',mnemonic,exc.args))from exc
    # Only architectural outputs are committed; diagnostics, other banks,
    # inputs, translation domain and event history retain their identities.
    frame.pc,frame.sp,frame.nzcv=local.pc,local.sp,local.nzcv
    arch.values.update(banks.writes)
    if mnemonic=='svc':arch.inputs[PROFILE_INPUT]=profile
    arch.events.append(event)
    return event


def enter_svc(arch,frame,word,profile):
    """Consume the actual SVC stop, or raise KeyError without state changes.

    profile is the caller's explicit routing ABI. On success, mutate only this
    Frame and architecture, retain existing diagnostics for the caller to
    clear, and return the event dictionary appended to arch.events.
    """
    return _transition(arch,frame,word,profile,'svc')


def eret(arch,frame,word):
    """Consume the actual ERET stop from known current banks, atomically.

    All required banks must already exist in arch.values/arch.inputs. No old
    WorkerState, Bus, context or register defaults may be imported.
    """
    try:profile=arch.inputs[PROFILE_INPUT]
    except (KeyError,AttributeError,TypeError)as exc:
        raise KeyError(('strict runtime trap','eret','explicit exception_profile input missing'))from exc
    return _transition(arch,frame,word,profile,'eret')
