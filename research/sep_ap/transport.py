"""Independent SEP transport finite ABI; live provider construction stays strict."""
import ctypes as C
from pathlib import Path
import subprocess
import send as s
from transport_target import B,POST,NUB_CREATE

CALLS={
    0x884ECA0:(1,'transport virtual +5f0'),0x884ECE4:(2,'transport virtual +638'),
    0x884ECF0:(2,'mailbox queue insertion +8851978'),0x884ED2C:(1,'transport virtual +5f8'),
    0x884ED68:(1,'transport virtual +688'),0x884EDA4:(1,'transport virtual +688'),
    0x884EDD4:(4,'assert wait deadline'),0x884EDE4:(2,'assert wait'),
    0x884EE0C:(1,'workloop virtual +c0'),0x884EE40:(1,'transport virtual +618'),
    0x884EE70:(1,'transport virtual +5f8'),0x884EE78:(1,'thread block'),
    0x884EEC0:(1,'transport virtual +5f0'),0x884EF04:(1,'transport virtual +5f8'),
    0x884EF1C:(0,'transport ready-state assertion'),
    0x884F6B0:(2,'typed allocation for AppleA7IOPNub')}


class State(s.State):
    def call(self,pc,target,args,sp):
        argc,role=CALLS[pc-B]
        request=dict(pc=pc,target=target,args=list(args)[:argc],role=role)
        self.trace.append(dict(op='external_call',**request))
        if self.external_provider is None:raise s.NeedInput('service',**request)
        result=self.external_provider(self,request)
        if result is None:raise s.NeedInput('service',**request)
        return result&((1<<64)-1)


class Result(C.Structure):_fields_=[('x0',s.U),('stop_pc',s.U)]


def build_readable(output):
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(output),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    return output


def readable(state,case,library):
    failure=[];callback_exceptions=[]
    def protect(fn,out):
        try:out[0]=fn();return 1
        except s.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:callback_exceptions.append(exc);return 0
    @s.READ
    def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
    @s.WRITE
    def write(ctx,pc,a,n,v):
        try:state.store(a,n,v,pc);return 1
        except s.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:callback_exceptions.append(exc);return 0
    @s.AUTH
    def auth(ctx,pc,key,raw,modifier,out):return protect(lambda:state.authenticate('IA'if key else'DA',raw,modifier,pc),out)
    @s.CALL
    def call(ctx,pc,target,n,args,out):return protect(lambda:state.call(pc,target,list(args[:n]),0),out)
    environment=s.Environment(None,read,write,auth,call);result=Result();lib=C.CDLL(str(library))
    if case['entry']==POST:
        method=lib.sep_transport_post;method.argtypes=[C.POINTER(s.Environment),s.U,s.U,s.U,s.U,C.POINTER(Result)]
        status=method(C.byref(environment),case['object'],case['message'],case['wait'],1000,C.byref(result))
    elif case['entry']==NUB_CREATE:
        method=lib.sep_nub_create_prefix;method.argtypes=[C.POINTER(s.Environment),s.U,s.U,C.POINTER(Result)]
        status=method(C.byref(environment),case['object'],case['provider'],C.byref(result))
    else:raise ValueError('explicit supported entry ABI required')
    if callback_exceptions:raise callback_exceptions[0]
    return dict(status=status,required=failure[0]if failure else None,x0=result.x0,stop_pc=result.stop_pc)
