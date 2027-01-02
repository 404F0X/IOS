"""SEP AP post-pop dispatch on an independent, strict component State/Bus."""
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
from threading import RLock
import send as common
from receive_target import B, ENTRY, END, LOOKUP, TABLE

CALL_SPECS={0x9518064:(6,'receive debug trace'),0x95180a8:(3,'wake control waiter'),
    0x95180d0:(2,'state4 receive handler'),0x9518148:(2,'endpoint receive virtual +118'),
    0x951816c:(1,'unregistered endpoint log'),0x9518178:(1,'save/disable interrupts'),
    0x9518184:(1,'receive queue spin lock'),0x95181b8:(1,'receive queue spin unlock'),
    0x95181c0:(1,'restore interrupts'),0x95181d4:(1,'bad endpoint log'),
    0x951825c:(0,'unregistered reserved endpoint assertion'),
    0x9518268:(2,'receive queue full assertion'),0x951826c:(0,'transport type assertion')}


def call_request(state,pc,target,args,sp):
    argc,role=CALL_SPECS[pc-B]
    value=dict(pc=pc,target=target,args=list(args)[:argc],role=role)
    if pc in (B+0x951816c,B+0x95181d4):
        value['stack_arguments']=[int.from_bytes(bytes(state.memory[sp+n]for n in range(8)),'little')]
    return value


class State(common.State):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.ram_lock=RLock()
    def load(self,*args):
        with self.ram_lock:return super().load(*args)
    def store(self,*args):
        with self.ram_lock:return super().store(*args)
    def compare_exchange_byte(self,pc,address,expected,desired):
        with self.ram_lock:
            old=self.load(address,1,pc)
            if old==expected&255:self.store(address,1,desired&255,pc)
            return old
    def call(self,pc,target,args,sp):
        request=call_request(self,pc,target,args,sp)
        self.trace.append(dict(op='external_call',**request))
        if self.external_provider is None:raise common.NeedInput('service',**request)
        result=self.external_provider(self,request)
        if result is None:raise common.NeedInput('service',**request)
        return result&((1<<64)-1)


class Bus(common.Bus):
    def __init__(self,state):super().__init__(state);self.atomic_active=False
    def atomic_begin(self):
        if self.atomic_active:raise KeyError('nested SEP receive atomic')
        self.state.ram_lock.acquire()
        self.atomic_active=True
    def atomic_end(self):
        if self.atomic_active:self.atomic_active=False;self.state.ram_lock.release()
    def read(self,*args):
        try:return super().read(*args)
        except KeyError:self.atomic_end();raise
    def write(self,*args):
        try:return super().write(*args)
        except KeyError:self.atomic_end();raise
    def emit(self,row):
        if row[0]=='event'and row[2]in(4,5,6):self.atomic_end()
        return super().emit(row)


class Result(C.Structure):_fields_=[('stop_pc',common.U),('completed',common.U)]
CAS8=C.CFUNCTYPE(C.c_int,C.c_void_p,common.U,common.U,C.c_uint,C.c_uint,C.POINTER(common.U))
class Environment(C.Structure):_fields_=common.Environment._fields_+[('cas8',CAS8)]


def restore(path,source,artifacts):
    """Restore this receive ABI's exact stopped Frame and its own RAM."""
    with gzip.open(path,'rt')as stream:saved=json.load(stream)
    if not saved.get('LAB','').startswith('independent SEP AP post-pop/post-lock ABI;'):
        raise ValueError('own SEP AP receive checkpoint required')
    state=State(source=source,proofs=saved['proofs'])
    for block in saved['memory']:
        address=int(block['address'],16)
        for n,byte in enumerate(bytes.fromhex(block['data_hex'])):
            if address+n in state.memory:raise ValueError('overlapping receive checkpoint RAM')
            state.memory[address+n]=byte
    state.trace=list(saved['trace']);abi=common.load_abi(artifacts);frame=abi.Frame();old=saved['frame']
    frame.x[:]=[int(value,16)for value in old['x']]
    frame.sp,frame.pc,frame.nzcv=(int(old[key],16)for key in('sp','pc','nzcv'))
    frame.error,frame.detail=int(old['error']),int(old['detail'],16)
    C.memmove(C.addressof(frame.q),bytes.fromhex(old['q']),C.sizeof(frame.q))
    return saved,state,abi,frame


def build_readable(path):
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(path),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    return path


def readable(state,manager,sp,message,debug_pointer,*,library,queue_only=False,saved_irq=0):
    failure=[];callback_exceptions=[]
    def protect(fn,out):
        try:out[0]=fn();return 1
        except common.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:callback_exceptions.append(exc);return 0
    @common.READ
    def read(ctx,pc,address,width,out):return protect(lambda:state.load(address,width,pc),out)
    @common.WRITE
    def write(ctx,pc,address,width,value):
        try:state.store(address,width,value,pc);return 1
        except common.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:callback_exceptions.append(exc);return 0
    @common.AUTH
    def auth(ctx,pc,key,raw,modifier,out):
        return protect(lambda:state.authenticate('IA'if key else'DA',raw,modifier,pc),out)
    @common.CALL
    def call(ctx,pc,target,argc,args,out):return protect(lambda:state.call(pc,target,list(args[:argc]),sp),out)
    @CAS8
    def cas8(ctx,pc,address,expected,desired,out):
        return protect(lambda:state.compare_exchange_byte(pc,address,expected,desired),out)
    env=Environment(None,read,write,auth,call,cas8);result=Result();lib=C.CDLL(str(library));U=common.U
    if queue_only:
        lib.sep_ap_receive_push.argtypes=[C.POINTER(Environment),U,U,U,C.POINTER(Result)]
        status=lib.sep_ap_receive_push(C.byref(env),manager,sp,saved_irq,C.byref(result))
    else:
        lib.sep_ap_receive_dispatch.argtypes=[C.POINTER(Environment),U,U,U,U,C.POINTER(Result)]
        status=lib.sep_ap_receive_dispatch(C.byref(env),manager,sp,message,debug_pointer,C.byref(result))
    if callback_exceptions:raise callback_exceptions[0]
    return dict(status=status,required=failure[0]if failure else None,
                stop_pc=result.stop_pc,completed=bool(result.completed))
