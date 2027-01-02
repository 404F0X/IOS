"""Execute explicit platform property-return policies on the retained AVD Bus.

No runtime property is selected here. Non-NULL/NULL are independent component
input contracts at the real platform caller's CMP/CSET/BL block.
"""
import ctypes as C
import gzip
import importlib.util
import json
from pathlib import Path
import subprocess
from accessor import State,NeedInput
import general_descriptor_dma as dma
from general_descriptor import READ,WRITE,B

CALLER,AFTER_POLICY=B+0x866E920,B+0x866E92C
SET_REQUIRED,SYSTEM,LOCK=B+0x8658950,B+0xAB3F2C0,B+0xABF7E80
STACK,STACK_SIZE=0x640000,0x4000


def frame_from_json(abi,saved):
    frame=abi.Frame();frame.x[:]=[int(v,16)for v in saved['x']]
    frame.sp,frame.pc,frame.nzcv=(int(saved[k],16)for k in ('sp','pc','nzcv'))
    C.memmove(C.addressof(frame.q),bytes.fromhex(saved['q']),C.sizeof(frame.q))
    frame.error=frame.detail=0
    return frame


def prepare(source_checkpoint,artifact_root,property_result,table):
    with gzip.open(source_checkpoint,'rt')as stream:saved=json.load(stream)
    assert saved['frame']['pc']==hex(B+0x8663254)
    assert saved['LAB'].startswith('independent AVD QARMA5 profile')
    state=State.from_json(dict(memory=saved['memory'],authentications=saved['authentications'],
        provenance='same retained AVD DMA checkpoint plus explicit platform property-return ABI'))
    assert SYSTEM not in state.memory and LOCK not in state.memory
    assert all(STACK+n not in state.memory for n in range(STACK_SIZE))
    for n in range(STACK_SIZE):state.memory[STACK+n]=0xCC
    path=artifact_root/'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1/adapter.py'
    spec=importlib.util.spec_from_file_location('avd_policy_retained_Frame_ABI',path)
    abi=importlib.util.module_from_spec(spec);spec.loader.exec_module(abi)
    paused_dma=frame_from_json(abi,saved['frame'])
    policy=abi.Frame();policy.x[:]=[0x100+n for n in range(31)]
    C.memset(C.addressof(policy.q),0xA5,C.sizeof(policy.q))
    policy.sp=STACK+STACK_SIZE-0x100;policy.pc=CALLER;policy.x[0]=property_result
    policy.x[30]=0x7FFF6000
    return saved,state,abi,paused_dma,policy,Bus(state,table)


def admit_store(state,pc,address,width,admissions):
    if address==SYSTEM and width==8 and pc in (B+0x865896C,B+0x86589A4):
        if all(address+n not in state.memory for n in range(width)):
            for n in range(width):state.memory[address+n]=0xCC
            admissions.append(dict(pc=hex(pc),address=hex(address),size=8,initial='CC',
                purpose='storage admitted only at actual IOMapper policy store'))


class Bus(dma.Bus):
    def __init__(self,state,table):
        super().__init__(state,table);self.admissions=[];self.atomic_active=False
    def write(self,address,value):
        admit_store(self.state,self.pc,address,len(value),self.admissions)
        return super().write(address,value)
    def atomic_begin(self):
        if self.atomic_active:raise KeyError('nested policy atomic')
        self.atomic_active=True
    def atomic_end(self):self.atomic_active=False
    def emit(self,row):
        if row[0]=='event'and row[2]in (4,5,6):self.atomic_end()
        return super().emit(row)


class Environment(C.Structure):_fields_=[('ctx',C.c_void_p),('read',READ),('write',WRITE)]


def build_library(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(path),str(Path(__file__).with_suffix('.c'))],check=True)
    return path


def readable(state,property_result,paused_dma,*,library):
    failure=[];admissions=[]
    @READ
    def read(ctx,pc,address,width,out):
        try:out[0]=state.load(address,width,pc);return 1
        except NeedInput as exc:failure.append(exc);return 0
    @WRITE
    def write(ctx,pc,address,width,value):
        admit_store(state,pc,address,width,admissions)
        state.store(address,width,value,pc);return 1
    env=Environment(None,read,write);U=C.c_uint64;stop=U()
    lib=C.CDLL(str(library))
    lib.mapper_policy_property_return.argtypes=[C.POINTER(Environment),U,C.POINTER(U)]
    status=lib.mapper_policy_property_return(C.byref(env),property_result,C.byref(stop))
    policy_completed=status==1
    if failure:return dict(policy_completed=False,required=failure[0].detail,admissions=admissions)
    if status!=1:raise NeedInput('policy_target_continuation',pc=stop.value)
    assert stop.value==AFTER_POLICY
    lib.mapper_policy_resume_dma_gate.argtypes=[C.POINTER(Environment),U,U,C.POINTER(U)]
    status=lib.mapper_policy_resume_dma_gate(C.byref(env),paused_dma.x[20],paused_dma.x[8],C.byref(stop))
    if failure:return dict(policy_completed=policy_completed,required=failure[0].detail,admissions=admissions)
    raise NeedInput('DMA_target_continuation',pc=stop.value)
