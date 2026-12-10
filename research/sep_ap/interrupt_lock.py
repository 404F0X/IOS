"""Explicit same-context architecture/atomic inputs, no IRQ delivery model."""
import ctypes as C
import send as s
from asc_v6 import State as ASCState
from interrupt_lock_target import B

LAB_KEYS={'IB':(0xA4376E91D50BC82F,0x5D09C7B3E1268AF4)}

class State(ASCState):
    def __init__(self,*,architecture=None,**kwargs):
        super().__init__(**kwargs);self.architecture=dict(architecture or{});self.arch_events=[]
    def architectural(self,pc,word):
        before=dict(self.architecture)
        if word==0xd53b4233:name='daif';value=self.architecture.get(name)
        elif word&0xffffffe0==0xd538d080:name='tpidr_el1';value=self.architecture.get(name)
        elif word in(0xd50347df,0xd50347ff):
            name='daif';value=self.architecture.get(name)
            if value is not None:
                self.architecture[name]=value|0x1c0 if word==0xd50347df else value&~0x1c0
                value=0
        elif word==0xd503205f:raise s.NeedInput('wait_event',pc=pc,role='contended spin WFE; no event input')
        else:raise s.NeedInput('architecture',pc=pc,word=word)
        if value is None:raise s.NeedInput('architecture_input',pc=pc,name=name)
        self.arch_events.append(dict(pc=pc,word=word,before=before,after=dict(self.architecture),value=value))
        return value

class Architecture(s.Architecture):
    def operation(self,pc,word,pointer,modifier):
        operation=self.sites[pc][1]
        if operation in('mrs','msr','wfe'):
            try:return self.state.architectural(pc,word)
            except s.NeedInput as exc:self.required=exc.detail;raise KeyError(exc.detail)from exc
        if operation=='autibsp':
            # Same accepted software IB authentication as RETAB, with the
            # instruction's own encoding still checked at this site.
            original=self.sites[pc];self.sites[pc]=(word,'retab')
            try:return super().operation(pc,word,pointer,modifier)
            finally:self.sites[pc]=original
        return super().operation(pc,word,pointer,modifier)

class Bus(s.Bus):
    def __init__(self,state):super().__init__(state);self.atomic_active=False
    def atomic_begin(self):
        if self.atomic_active:raise KeyError('nested serial atomic')
        self.atomic_active=True
    def atomic_end(self):self.atomic_active=False
    def emit(self,row):
        self.events.append(row)
        if row[0]=='event'and row[2]==4:
            assert self.atomic_active
            self.state.trace.append(dict(op='compare_exchange_acquire',pc=row[1],width=row[3],
                address=row[4],expected=row[5],desired=row[6],observed=row[7],
                ordering='serial lab acquire; no cross-CPU scheduler'))
            self.atomic_end()
        return True

ARCH=C.CFUNCTYPE(C.c_int,C.c_void_p,s.U,C.c_uint32,C.POINTER(s.U))
CAS=C.CFUNCTYPE(C.c_int,C.c_void_p,s.U,s.U,s.U,s.U,C.POINTER(s.U))
class Environment(C.Structure):_fields_=[('ctx',C.c_void_p),('read',s.READ),('write',s.WRITE),('arch',ARCH),('cas',CAS)]
class Result(C.Structure):_fields_=[('x0',s.U),('stop_pc',s.U)]

def readable(state,entry,object,argument,library):
    errors=[];exceptions=[]
    def protect(fn,out=None):
        try:
            value=fn()
            if out is not None:out[0]=value
            return 1
        except s.NeedInput as exc:errors.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.READ
    def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
    @s.WRITE
    def write(ctx,pc,a,n,value):return protect(lambda:state.store(a,n,value,pc))
    @ARCH
    def architecture(ctx,pc,word,out):return protect(lambda:state.architectural(pc,word),out)
    @CAS
    def cas(ctx,pc,a,expected,desired,out):
        def perform():
            value=state.load(a,8,pc)
            if value==expected:state.store(a,8,desired,pc)
            state.trace.append(dict(op='compare_exchange_acquire',pc=pc,width=8,address=a,
                expected=expected,desired=desired,observed=value,ordering='serial lab acquire; no cross-CPU scheduler'))
            return value
        return protect(perform,out)
    env=Environment(None,read,write,architecture,cas);result=Result();lib=C.CDLL(str(library))
    lib.interrupt_lock.argtypes=[C.POINTER(Environment),s.U,s.U,s.U,C.POINTER(Result)]
    status=lib.interrupt_lock(C.byref(env),entry,object,argument,C.byref(result))
    if exceptions:raise exceptions[0]
    return dict(status=status,x0=result.x0,stop_pc=result.stop_pc,required=errors[0]if errors else None)
