"""Independent SEP AP controller State/Bus and strict readable-C interface."""
import ctypes as C
from dataclasses import dataclass,field
import gzip
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

from target import B,ENTRY,END,DEBUG_GOT,STATE_FLAG
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from research.sptm.owner_pac import qarma,authenticate48

U=C.c_uint64
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U))
WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,U)
AUTH=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,U,U,C.POINTER(U))
CALL=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U),C.POINTER(U))


class NeedInput(Exception):
    def __init__(self,kind,**fields):self.detail=dict(kind=kind,**fields);super().__init__(str(self.detail))


def blend(address,diversity):return(address&0xFFFFFFFFFFFF)|(diversity<<48)


@dataclass
class State:
    memory:dict=field(default_factory=dict)
    proofs:list=field(default_factory=list)
    trace:list=field(default_factory=list)
    source:dict=field(default_factory=dict)
    external_provider:object=None

    def load(self,address,width,pc):
        if (address,width,pc)==(DEBUG_GOT,8,B+0x951A314):
            value=self.source['debug_GOT']['fixup']['target']
            assert not any(address+n in self.memory for n in range(width))
            self.trace.append(dict(op='load',pc=pc,address=address,width=width,value=value,
                source='actual unauthenticated image GOT rebase; pointee is separate runtime input'))
            return value
        missing=next((address+n for n in range(width)if address+n not in self.memory),None)
        if missing is not None:raise NeedInput('memory',pc=pc,address=address,width=width,first_missing=missing)
        value=int.from_bytes(bytes(self.memory[address+n]for n in range(width)),'little')
        self.trace.append(dict(op='load',pc=pc,address=address,width=width,value=value));return value

    def store(self,address,width,value,pc):
        missing=next((address+n for n in range(width)if address+n not in self.memory),None)
        if missing is not None:raise NeedInput('write_storage',pc=pc,address=address,width=width,first_missing=missing)
        value&=(1<<(8*width))-1
        for n,byte in enumerate(value.to_bytes(width,'little')):self.memory[address+n]=byte
        self.trace.append(dict(op='store',pc=pc,address=address,width=width,value=value))

    def authenticate(self,key,raw,modifier,pc):
        for proof in self.proofs:
            if (proof['key'],proof['raw'],proof['modifier'])==(key,raw,modifier):
                self.trace.append(dict(op='authentication_input',pc=pc,key=key,raw=raw,modifier=modifier,result=proof['result']))
                return proof['result']
        raise NeedInput('authenticated_pointer',pc=pc,key=key,raw=raw,modifier=modifier)

    def call(self,pc,target,args,sp):
        request=call_request(self,pc,target,args,sp)
        self.trace.append(dict(op='external_call',**request))
        if self.external_provider is None:raise NeedInput('service',**request)
        # A real composed implementation owns all side effects and the result.
        result=self.external_provider(self,request)
        if result is None:raise NeedInput('service',**request)
        return result&0xFFFFFFFFFFFFFFFF


CALL_SPECS={
    0x951A25C:(1,'scheduler virtual +b8'),0x951A2F8:(1,'scheduler virtual +b8'),
    0x951A350:(6,'AP debug trace'),0x951A39C:(5,'transport postMailbox virtual +590'),
    0x951A3B0:(1,'post-send watchdog condition'),0x951A3BC:(1,'post-send watchdog'),
    0x951A3C8:(1,'postMailbox failure handling'),0x951A3E0:(1,'AP status log'),
    0x951A414:(2,'scheduler virtual +f8'),0x951A444:(1,'wake/ready transition'),
    0x951A458:(1,'wake completion'),0x951A460:(0,'busy-state assertion thunk'),
    0x951A464:(0,'endpoint ff assertion thunk'),0x951A468:(0,'endpoint range assertion thunk'),
    0x951A488:(1,'fatal postMailbox log'),0x951A48C:(0,'handshake marker assertion thunk'),
    0x951A498:(2,'wake failure state'),0x951A4AC:(3,'wake failure report')}


def call_request(state,pc,target,args,sp):
    argc,role=CALL_SPECS[pc-B];args=list(args)[:argc]
    request=dict(pc=pc,target=target,args=args,role=role)
    count=0
    if pc==B+0x951A3E0:count=1 if args[0]==B+0x74A043F else 2
    if pc==B+0x951A488:count=4
    if count:
        # Inspection of target-produced call arguments, not extra guest loads.
        request['stack_arguments']=[int.from_bytes(bytes(state.memory[sp+n*8+k]for k in range(8)),'little')for n in range(count)]
    return request


class Bus:
    def __init__(self,state):self.state=state;self.pc=0;self.code={};self.events=[];self.required=None
    def read(self,address,width):
        self.failed_beat=(address,width)
        try:return self.state.load(address,width,self.pc).to_bytes(width,'little')
        except NeedInput as exc:self.required=exc.detail;raise KeyError(exc.detail)from exc
    def write(self,address,data):
        self.failed_beat=(address,len(data))
        try:self.state.store(address,len(data),int.from_bytes(data,'little'),self.pc)
        except NeedInput as exc:self.required=exc.detail;raise KeyError(exc.detail)from exc
    def emit(self,row):self.events.append(row);return True
    def atomic_begin(self):raise KeyError('SEP send controller contains no atomic operation')
    def atomic_end(self):pass


class Architecture:
    """Explicit software LAB return-key profile; virtual auth stays an input."""
    def __init__(self,state,sites,keys):self.state,self.sites,self.keys=state,sites,keys;self.events=[];self.required=None
    def operation(self,pc,word,pointer,modifier):
        expected,operation=self.sites[pc];assert expected==word
        if operation in ('pacibsp','retab'):
            lo,hi=self.keys['IB']
            if operation=='pacibsp':value=qarma.sign_canonical48(pointer,modifier,lo,hi,algorithm='qarma5',version='base')
            else:
                value,matched=authenticate48(pointer,modifier,lo,hi,algorithm='qarma5',version='base')
                if not matched:raise KeyError(('SEP AP software LAB return authentication failed',hex(pc)))
            self.events.append(dict(pc=hex(pc),operation=operation,key='IB',software_LAB=True,native_key=False))
            return value
        key='DA'if operation=='autda'else'IA'
        try:return self.state.authenticate(key,pointer,modifier,pc)
        except NeedInput as exc:self.required=exc.detail;raise KeyError(exc.detail)from exc


def load_abi(artifacts):
    path=artifacts/'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1/adapter.py'
    spec=importlib.util.spec_from_file_location('sep_ap_generic_Frame_ABI',path)
    abi=importlib.util.module_from_spec(spec);spec.loader.exec_module(abi);return abi


def snapshot(frame):
    return dict(x=list(map(hex,frame.x)),sp=hex(frame.sp),pc=hex(frame.pc),nzcv=hex(frame.nzcv),
        error=int(frame.error),detail=hex(frame.detail),q=bytes(frame.q).hex())


def blocks(memory):
    result=[]
    for address in sorted(memory):
        if result and result[-1][0]+len(result[-1][1])==address:result[-1][1].append(memory[address])
        else:result.append((address,bytearray([memory[address]])))
    return [dict(address=hex(address),data_hex=bytes(data).hex())for address,data in result]


def save(path,frame,state,extra):
    value=dict(frame=snapshot(frame),memory=blocks(state.memory),proofs=state.proofs,trace=state.trace,**extra)
    with gzip.open(path,'wt')as stream:json.dump(value,stream,separators=(',',':'))


def restore(path,source,artifacts):
    """Recover this component's exact stopped Frame/Bus; add no missing inputs."""
    with gzip.open(path,'rt')as stream:saved=json.load(stream)
    if not saved.get('LAB','').startswith('independent SEP AP software QARMA5'):
        raise ValueError('own SEP AP checkpoint required')
    state=State(source=source,proofs=saved['proofs'])
    for block in saved['memory']:
        address=int(block['address'],16)
        for n,byte in enumerate(bytes.fromhex(block['data_hex'])):
            if address+n in state.memory:raise ValueError('overlapping checkpoint RAM')
            state.memory[address+n]=byte
    state.trace=list(saved['trace']);abi=load_abi(artifacts);frame=abi.Frame();old=saved['frame']
    frame.x[:]=[int(value,16)for value in old['x']]
    frame.sp,frame.pc,frame.nzcv=(int(old[key],16)for key in('sp','pc','nzcv'))
    frame.error,frame.detail=int(old['error']),int(old['detail'],16)
    C.memmove(C.addressof(frame.q),bytes.fromhex(old['q']),C.sizeof(frame.q))
    keys={key:tuple(int(value,16)for value in pair)for key,pair in saved['software_LAB_keys'].items()}
    return saved,state,abi,frame,keys


class Environment(C.Structure):_fields_=[('ctx',C.c_void_p),('read',READ),('write',WRITE),('auth',AUTH),('call',CALL)]
class Result(C.Structure):_fields_=[(name,U)for name in('x0','stop_pc','request','request_address','request_valid')]


def build_readable(output):
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(output),
        str(Path(__file__).with_suffix('.c'))],check=True);return output


def readable(state,manager,endpoint_pointer,message_pointer,flags_pointer,incoming_sp,*,library,budget=1000):
    failure=[];callback_exceptions=[]
    def protect(fn,out):
        try:out[0]=fn();return 1
        except NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:callback_exceptions.append(exc);return 0
    @READ
    def read(ctx,pc,address,width,out):return protect(lambda:state.load(address,width,pc),out)
    @WRITE
    def write(ctx,pc,address,width,value):
        try:state.store(address,width,value,pc);return 1
        except NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:callback_exceptions.append(exc);return 0
    @AUTH
    def auth(ctx,pc,key,raw,modifier,out):return protect(lambda:state.authenticate('IA'if key else'DA',raw,modifier,pc),out)
    @CALL
    def call(ctx,pc,target,argc,args,out):return protect(lambda:state.call(pc,target,list(args[:argc]),incoming_sp-0x90),out)
    env=Environment(None,read,write,auth,call);result=Result();lib=C.CDLL(str(library))
    lib.sep_ap_send.argtypes=[C.POINTER(Environment),U,U,U,U,U,U,C.POINTER(Result)]
    status=lib.sep_ap_send(C.byref(env),manager,endpoint_pointer,message_pointer,flags_pointer,incoming_sp,budget,C.byref(result))
    if callback_exceptions:raise callback_exceptions[0]
    return dict(status=status,required=failure[0]if failure else None,
        result={name:getattr(result,name)for name,_ in Result._fields_})
