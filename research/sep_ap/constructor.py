"""Own finite post-allocation object and explicit software PAC keys."""
import ctypes as C
import send as s
from constructor_target import B,CTOR,POST_ALLOC,STATIC,META

LAB_KEYS={'IB':(0xA4376E91D50BC82F,0x5D09C7B3E1268AF4),
          'DA':(0x93B8D67120EC5FA4,0x16AE092CB37F80D5)}

class Architecture(s.Architecture):
    def operation(self,pc,word,pointer,modifier):
        if self.sites[pc][1]=='pacda':
            assert self.sites[pc][0]==word
            lo,hi=self.keys['DA'];value=s.qarma.sign_canonical48(pointer,modifier,lo,hi,algorithm='qarma5',version='base')
            self.events.append(dict(pc=hex(pc),operation='pacda',pointer=hex(pointer),modifier=hex(modifier),
                result=hex(value),key='DA',software_LAB=True,native_key=False))
            return value
        return super().operation(pc,word,pointer,modifier)

class Bus(s.Bus):
    def __init__(self,state):super().__init__(state);self.atomic_active=False
    def atomic_begin(self):
        assert not self.atomic_active;self.atomic_active=True
    def atomic_end(self):self.atomic_active=False

PAC=C.CFUNCTYPE(C.c_int,C.c_void_p,s.U,s.U,s.U,C.POINTER(s.U))
class Environment(C.Structure):_fields_=[('ctx',C.c_void_p),('read',s.READ),('write',s.WRITE),('pac',PAC)]

def readable(state,sites,entry,object,library,*,keys=None):
    errors=[];exceptions=[];arch=Architecture(state,sites,LAB_KEYS if keys is None else keys)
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
    @PAC
    def pac(ctx,pc,pointer,modifier,out):return protect(lambda:arch.operation(pc,sites[pc][0],pointer,modifier),out)
    lib=C.CDLL(str(library));lib.constructor.argtypes=[C.POINTER(Environment),s.U,s.U]
    env=Environment(None,read,write,pac);rc=lib.constructor(C.byref(env),entry,object)
    if exceptions:raise exceptions[0]
    return dict(status=rc,required=errors[0]if errors else None,architecture_events=arch.events)
