"""Strict same-Bus ASC-v6 pop components and authenticated caller adapter."""
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
import send as common
from mailbox_receive_target import B,POP,BATCH,READY,RAW,READ32,LOCK

CALLS={
    0x884AA0C:(3,'ASC-v6 batch receive virtual +5b8'),
    0x884AAAC:(1,'ASC-v6 receive lock virtual +600'),
    0x884AAE0:(2,'ASC-v6 register read virtual +640'),
    0x884AB44:(2,'ASC-v6 OUTBOX pair read virtual +630'),
    0x884ABB4:(1,'ASC-v6 receive unlock virtual +608'),
    0x884ABD4:(0,'null output assertion'),0x884ABD8:(0,'null count pointer assertion'),
    0x884B488:(1,'save/disable interrupts'),0x884B494:(1,'receive spin lock'),
    0x884F0EC:(1,'ASC hardware-error panic'),0x88516F8:(3,'trace index compare-and-swap')}


class State(common.State):
    """Finite LAB MMIO read samples are separate from persistent RAM.

    The native mapped-register pointer is a required input. These samples have
    no hardware address discovery, FIFO advancement or invented status updates.
    """
    def __init__(self,*args,mmio_base=None,samples=None,**kwargs):
        super().__init__(*args,**kwargs);self.mmio_base=mmio_base
        self.samples={tuple(k):list(v)for k,v in(samples or{}).items()};self.sample_reads=[]
    def load(self,address,width,pc):
        if self.mmio_base is not None and pc in(B+0x884ABEC,B+0x884B4F4):
            if width==16:
                low=self.samples.get((address,8),[]);high=self.samples.get((address+8,8),[])
                if not low or not high:raise common.NeedInput('mmio_read',pc=pc,address=address,width=16,
                    source='explicit mapped register ABI; live value required')
                value=low.pop(0)|(high.pop(0)<<64)
                self.trace.append(dict(op='load',pc=pc,address=address,width=16,value=value,
                    source='explicit finite LAB register-read pair sample'))
                self.sample_reads.append(dict(pc=pc,address=address,width=16,value=value));return value
            key=(address,width);queue=self.samples.get(key,[])
            if not queue:raise common.NeedInput('mmio_read',pc=pc,address=address,width=width,
                source='explicit mapped register ABI; live value required')
            value=queue.pop(0)
            self.trace.append(dict(op='load',pc=pc,address=address,width=width,value=value,
                source='explicit finite LAB register-read sample'))
            self.sample_reads.append(dict(pc=pc,address=address,width=width,value=value));return value
        return super().load(address,width,pc)
    def call(self,pc,target,args,sp):return external(self,pc,target,args,sp)


def external(state,pc,target,args,sp):
    argc,role=CALLS[pc-B];request=dict(pc=pc,target=target,args=list(args)[:argc],role=role)
    if pc==B+0x884F0EC:
        request['stack_arguments']=[int.from_bytes(bytes(state.memory[sp+8*n+j]for j in range(8)),'little')for n in range(4)]
    state.trace.append(dict(op='external_call',**request))
    provider=state.external_provider
    if provider is None:raise common.NeedInput('service',**request)
    value=provider(state,request)
    if value is None:raise common.NeedInput('service',**request)
    return value&((1<<64)-1)


class Result(C.Structure):_fields_=[('x0',common.U),('stop_pc',common.U)]
READ_PAIR=C.CFUNCTYPE(C.c_int,C.c_void_p,common.U,common.U,C.POINTER(common.U),C.POINTER(common.U))
class Environment(C.Structure):_fields_=common.Environment._fields_+[('read_pair',READ_PAIR)]


def build_readable(output):
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(output),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    return output


def readable(state,entry,args,incoming_sp,*,library,tail=False,budget=1000):
    """Run known target methods on the supplied State, preserving its identity."""
    failure=[];exceptions=[];lib=C.CDLL(str(library));U=common.U
    def protect(fn,out):
        try:out[0]=fn();return 1
        except common.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @common.READ
    def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
    @common.WRITE
    def write(ctx,pc,a,n,v):
        try:state.store(a,n,v,pc);return 1
        except common.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @common.AUTH
    def auth(ctx,pc,key,raw,modifier,out):return protect(lambda:state.authenticate('IA'if key else'DA',raw,modifier,pc),out)
    @READ_PAIR
    def read_pair(ctx,pc,address,low,high):
        try:
            value=state.load(address,16,pc);low[0]=value&((1<<64)-1);high[0]=value>>64;return 1
        except common.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @common.CALL
    def call(ctx,pc,target,n,arguments,out):
        def perform():
            argv=list(arguments[:n])
            if target in(POP,BATCH,READY,RAW,READ32,LOCK):
                # Every virtual invocation reaches here after the two actual
                # authentication operations. Route the resolved target only.
                if pc-B in(0x884AA0C,0x884AAAC,0x884AAE0,0x884AB44,0x884ABB4):
                    if not any(row.get('op')=='authentication_input'and row.get('pc')==pc
                        and row.get('key')=='IA'and row.get('result')==target for row in state.trace[-2:]):
                        raise ValueError('resolved virtual target requires observed authentication')
                nested_sp=incoming_sp-(0x20 if entry==POP else 0x40 if entry==BATCH else 0)
                nested=readable(state,target,argv,nested_sp,library=library,budget=budget)
                if nested['required']:raise common.NeedInput(**nested['required'])
                if nested['status']!=1:raise common.NeedInput('code_continuation',pc=nested['stop_pc'])
                return nested['x0']
            sp=incoming_sp-0x30 if entry==B+0x884F0A0 else incoming_sp
            return external(state,pc,target,argv,sp)
        return protect(perform,out)
    env=Environment(None,read,write,auth,call,read_pair);result=Result()
    if tail:
        name='sep_mb_raw_call_tail';values=[args[0],args[1],args[2],args[3],args[4],budget]
    elif entry==POP:name='sep_mb_pop';values=[args[0],args[2],incoming_sp]
    elif entry==BATCH:name='sep_mb_batch';values=[args[0],args[1],args[2],incoming_sp,budget]
    elif entry==READY:name='sep_mb_ready';values=[args[0]]
    elif entry==RAW:name='sep_mb_raw';values=[args[0],args[1]]
    elif entry==READ32:name='sep_mb_read32';values=[args[0],args[1]]
    elif entry==LOCK:name='sep_mb_lock';values=[args[0]]
    else:raise ValueError('entry outside implemented mailbox components')
    fn=getattr(lib,name);fn.argtypes=[C.POINTER(Environment)]+[U]*len(values)+[C.POINTER(Result)]
    status=fn(C.byref(env),*values,C.byref(result))
    if exceptions:raise exceptions[0]
    return dict(status=status,required=failure[0]if failure else None,x0=result.x0,stop_pc=result.stop_pc)


def authenticated_pop(request,state,caller_frame,*,library):
    """External-call adapter: consume an actually resolved +598 request.

    The caller retains its Frame/Bus and performs its normal return ABI after
    success. The adapter never installs a pointer, changes the caller PC, or
    reconstructs earlier lock/constructor history.
    """
    pc,target=request['pc'],request['target']
    if pc not in(B+0x9518008,B+0x951821C)or target!=POP:
        raise ValueError('request is not the bound ASC-v6 +598 method')
    if not any(row.get('op')=='authentication_input'and row.get('pc')==pc
        and row.get('key')=='IA'and row.get('result')==target for row in state.trace[-3:]):
        raise ValueError('same-State successful caller authentication is required')
    result=readable(state,POP,request['args'],caller_frame.sp,library=library)
    if result['required']:raise common.NeedInput(**result['required'])
    if result['status']!=1:raise common.NeedInput('code_continuation',pc=result['stop_pc'])
    return result['x0']


def restore(path,source,artifacts):
    """Restore an exact own-component checkpoint and its unconsumed samples."""
    with gzip.open(path,'rt')as stream:saved=json.load(stream)
    if not saved.get('LAB','').startswith('independent SEP mailbox receive finite ABI;'):
        raise ValueError('own mailbox receive checkpoint required')
    samples=saved['mmio_samples'];state=State(source=source,proofs=saved['proofs'],
        mmio_base=int(samples['base'],16)if saved['explicit_component_input'].get('mapping')else None,
        samples={(int(row['address'],16),row['width']):row['values']for row in samples['remaining']})
    for block in saved['memory']:
        address=int(block['address'],16)
        for n,byte in enumerate(bytes.fromhex(block['data_hex'])):
            if address+n in state.memory:raise ValueError('overlapping checkpoint RAM')
            state.memory[address+n]=byte
    state.trace=saved['trace'];state.sample_reads=samples['consumed'];abi=common.load_abi(artifacts)
    frame=abi.Frame();old=saved['frame'];frame.x[:]=[int(v,16)for v in old['x']]
    frame.sp,frame.pc,frame.nzcv=(int(old[k],16)for k in('sp','pc','nzcv'))
    frame.error,frame.detail=int(old['error']),int(old['detail'],16)
    C.memmove(C.addressof(frame.q),bytes.fromhex(old['q']),C.sizeof(frame.q))
    keys={k:tuple(int(v,16)for v in pair)for k,pair in saved['software_LAB_keys'].items()}
    return saved,state,abi,frame,keys
