"""Reusable strict finite-MMIO backend/leaf entry, independent of controllers."""
import ctypes as C
import send as s
from asc_v6_target import B,WRITE128,LOCK,UNLOCK,WORKLOOP

CALLS={B+0x884B404:('interrupt-state change (false)',1),
       B+0x884B410:('IOSimpleLockLock',1),B+0x884B444:('IOSimpleLockUnlock',1),
       B+0x884B464:('interrupt-state restore',1),B+0x884EB40:('workloop virtual+b0',1)}

class State(s.State):
    """Unprovided object/register bytes raise NeedInput; no FIFO emulation."""
    def call(self,pc,target,args,sp):
        role,argc=CALLS[pc];request=dict(pc=pc,target=target,args=list(args)[:argc],role=role)
        self.trace.append(dict(op='external_call',**request))
        if self.external_provider is None:raise s.NeedInput('service',**request)
        result=self.external_provider(self,request)
        if result is None:raise s.NeedInput('service',**request)
        return result&((1<<64)-1)

Environment=s.Environment
class Result(C.Structure):_fields_=[('x0',s.U),('stop_pc',s.U)]

def readable(state,entry,object,arg1,library):
    failures=[];exceptions=[]
    @s.READ
    def read(ctx,pc,a,n,out):
        try:out[0]=state.load(a,n,pc);return 1
        except s.NeedInput as exc:failures.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.WRITE
    def write(ctx,pc,a,n,v):
        try:state.store(a,n,v,pc);return 1
        except s.NeedInput as exc:failures.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.AUTH
    def auth(ctx,pc,key,raw,modifier,out):
        try:out[0]=state.authenticate('IA'if key else'DA',raw,modifier,pc);return 1
        except s.NeedInput as exc:failures.append(exc.detail);return 0
    @s.CALL
    def call(ctx,pc,target,n,args,out):
        try:out[0]=state.call(pc,target,list(args[:n]),0);return 1
        except s.NeedInput as exc:failures.append(exc.detail);return 0
    function={WRITE128:'asc_v6_write_inbox',LOCK:'asc_v6_lock',UNLOCK:'asc_v6_unlock',WORKLOOP:'asc_v6_workloop'}[entry]
    lib=C.CDLL(str(library));method=getattr(lib,function)
    method.argtypes=[C.POINTER(Environment),s.U,s.U,C.POINTER(Result)]
    env=Environment(None,read,write,auth,call);result=Result()
    status=method(C.byref(env),object,arg1,C.byref(result))
    if exceptions:raise exceptions[0]
    return dict(status=status,x0=result.x0,stop_pc=result.stop_pc,required=failures[0]if failures else None)
