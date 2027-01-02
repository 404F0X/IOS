"""Strict char-key query entry on the retained AVD Bus, with DMA paused.

Entry is an explicit IORegistryEntry::getProperty(char const*) component ABI.
The target AppleARMPE vtable binds this implementation. A platform instance,
symbol pool, property table, or platform policy is never fabricated here.
"""
import ctypes as C
import gzip
import importlib.util
import json
from pathlib import Path
import subprocess
from accessor import State,NeedInput
from general_descriptor_build import image_binding,B
from mapper_policy import frame_from_json
from general_descriptor_dma import Bus as PriorBus

ENTRY,KEY,POOL=B+0x85FA78C,B+0x70A67BF,B+0xABF7878
STACK,STACK_SIZE=0x680000,0x4000
RETURN=0x7FFF7000


def prepare(source_checkpoint,artifact_root,kernel,platform_object):
    with gzip.open(source_checkpoint,'rt')as stream:saved=json.load(stream)
    assert saved['frame']['pc']==hex(B+0x8663254)
    assert saved['LAB'].startswith('independent AVD QARMA5 profile')
    state=State.from_json(dict(memory=saved['memory'],authentications=saved['authentications'],
        provenance='retained own AVD DMA Bus plus explicit platform char-getter component entry'))
    for address in (B+0xAB3F2C0,B+0xABF7E80,platform_object,POOL):
        assert address not in state.memory
    assert all(STACK+n not in state.memory for n in range(STACK_SIZE))
    for n in range(STACK_SIZE):state.memory[STACK+n]=0xCC
    adapter=artifact_root/'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1/adapter.py'
    spec=importlib.util.spec_from_file_location('avd_platform_query_Frame_ABI',adapter)
    abi=importlib.util.module_from_spec(spec);spec.loader.exec_module(abi)
    paused=frame_from_json(abi,saved['frame'])
    query=abi.Frame();query.x[:]=[0x100+n for n in range(31)]
    C.memset(C.addressof(query.q),0xA5,C.sizeof(query.q))
    query.pc=ENTRY;query.sp=STACK+STACK_SIZE-0x100
    query.x[0],query.x[1],query.x[30]=platform_object,KEY,RETURN
    _,_,image,_=image_binding(kernel)
    return saved,state,abi,paused,query,Bus(state,image)


def read_view(state,image,address,width,pc):
    ranges=((B+0x7FC6800,0x20),(B+0x70A67B0,0x30))
    allowed=(B+0x7FC683C,B+0x7FC6844,B+0x7FC6850,B+0x7FC6860,B+0x7FC0AF8,B+0x7FC0B10)
    if pc in allowed and any(a<=address and address+width<=a+n for a,n in ranges):
        assert not any(address+n in state.memory for n in range(width))
        data=bytes(image.raw_byte(address+n)for n in range(width))
        state.trace.append(dict(op='load',pc=pc,address=address,width=width,value=int.from_bytes(data,'little'),
            source='target immutable C string or strnlen mask table'))
        return data
    return state.load(address,width,pc).to_bytes(width,'little')


class Bus(PriorBus):
    def __init__(self,state,image):super().__init__(state,b'');self.image=image
    def read(self,address,width):
        self.failed_beat=(address,width)
        try:return read_view(self.state,self.image,address,width,self.pc)
        except NeedInput as exc:raise KeyError(exc.detail)from exc


READ=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint,C.c_void_p)
SYS=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_uint32,C.POINTER(C.c_uint64))
class Environment(C.Structure):_fields_=[('ctx',C.c_void_p),('read',READ),('sys',SYS)]


def build_library(path):
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(path),
        str(Path(__file__).with_suffix('.c'))],check=True)
    return path


def readable(state,image,platform_object,*,library):
    failure=[]
    @READ
    def read(ctx,pc,address,width,out):
        try:C.memmove(out,read_view(state,image,address,width,pc),width);return 1
        except NeedInput as exc:failure.append(exc);return 0
    @SYS
    def sys(ctx,pc,encoding,out):
        assert encoding==0xD538D088
        if state.tpidr_el1 is None:
            failure.append(NeedInput('system_register',name='TPIDR_EL1',pc=pc,encoding=encoding));return 0
        out[0]=state.tpidr_el1;return 1
    lib=C.CDLL(str(library));U=C.c_uint64;stop,length=U(),U()
    lib.mapper_platform_query_prefix.argtypes=[C.POINTER(Environment),U,U,C.POINTER(U),C.POINTER(U)]
    env=Environment(None,read,sys)
    status=lib.mapper_platform_query_prefix(C.byref(env),platform_object,KEY,C.byref(stop),C.byref(length))
    if failure:return dict(required=failure[0].detail,key_length=length.value,stop_pc=stop.value)
    if status==2:return dict(required=dict(kind='target_continuation',pc=stop.value),key_length=length.value)
    raise RuntimeError('query prefix stopped without an input boundary')
