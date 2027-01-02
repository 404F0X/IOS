"""Explicit IOGeneralMemoryDescriptor method ABI, backed by its readable C.

No descriptor class is inferred. bind_accessor routes only the exact method
address produced by the accessor's immediately preceding IA authentication.
The caller supplies its own State, method stack and authenticated inputs.
"""
from __future__ import annotations
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
from accessor import State,NeedInput,number

B=0xFFFFFE0000000000
ENTRY,END=B+0x8662E10,B+0x86630F0
GUARD,MAPPER,PAGE_SIZE=B+0xAB4D000,B+0xABF7E98,B+0xABA3A70
DMA_CALL,MEMORY_ENTRY_CALL=B+0x8662FC8,B+0x847049C
U=C.c_uint64
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U))
WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,U)
AUTH=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint,U,U,C.POINTER(U))
SERVICE=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,U,U,U,U,C.POINTER(U))


class Environment(C.Structure):
    _fields_=[('ctx',C.c_void_p),('read',READ),('write',WRITE),('auth',AUTH),('service',SERVICE)]


class Result(C.Structure):
    _fields_=[('address',U),('stop_pc',U)]


def build_library(output):
    output=Path(output)
    output.parent.mkdir(parents=True,exist_ok=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(output),str(Path(__file__).with_suffix('.c'))],check=True)
    return output


def role(pc):
    if pc==DMA_CALL:return 'descriptor_dmaCommandOperation_first_segment'
    if pc in (B+0x8662EA4,B+0x8662F54):return 'memory_entry_get_segment'
    if pc in (B+0x8663024,B+0x866307C):return 'mapper_mapToPhysicalAddress'
    return 'stack_guard_failure_noreturn'


def get_physical_segment(state,descriptor,offset,length_pointer,options,*,stack_pointer,
                         library,loop_budget=1000000):
    """X0=this, X1=offset, X2=IOByteCount*, W3=options; own incoming SP.

    Raises the original NeedInput at an absent load/authentication/callee.
    Service callbacks receive only the callee's actual declared arguments.
    """
    if stack_pointer&15:raise ValueError('method incoming SP must be 16-byte aligned')
    lib=C.CDLL(str(library))
    lib.general_descriptor_get_segment.argtypes=[C.POINTER(Environment),U,U,U,C.c_uint32,U,U,C.POINTER(Result)]
    failure=[]
    def protect(fn,out):
        try:out[0]=fn();return 1
        except NeedInput as exc:failure.append(exc);return 0
    @READ
    def read(ctx,pc,address,width,out):
        return protect(lambda:state.load(address,width,pc),out)
    @WRITE
    def write(ctx,pc,address,width,value):
        try:state.store(address,width,value,pc);return 1
        except NeedInput as exc:failure.append(exc);return 0
    @AUTH
    def auth(ctx,pc,key,raw,modifier,out):
        return protect(lambda:state.authenticate('IA'if key else 'DA',raw,modifier,pc),out)
    @SERVICE
    def service(ctx,pc,target,argc,a0,a1,a2,a3,out):
        return protect(lambda:state.dispatch(target,(a0,a1,a2,a3)[:argc],pc,role(pc)),out)
    env=Environment(None,read,write,auth,service);result=Result()
    status=lib.general_descriptor_get_segment(C.byref(env),descriptor,offset,length_pointer,
        options,stack_pointer,loop_budget,C.byref(result))
    if failure:raise failure[0]
    if status==-2:raise NeedInput('loop_budget',pc=result.stop_pc,budget=loop_budget)
    if status==-3:raise NeedInput('noreturn_service_continuation',target=result.stop_pc)
    if status!=1:raise RuntimeError('descriptor callback stopped without an input request')
    state.trace.append(dict(op='return',pc=B+0x86630E8,x0=result.address))
    return result.address


def bind_accessor(state,*,stack_pointer,library):
    """Install exact-target routing without changing the existing accessor."""
    previous=state.service_provider
    def dispatch(st,event):
        if event['target']!=ENTRY or event['role']!='descriptor_getPhysicalSegment':
            return None if previous is None else previous(st,event)
        proof=st.trace[-2]if len(st.trace)>1 else {}
        if not (proof.get('op')=='authentication_input'and proof.get('key')=='IA'
                and proof.get('result')==ENTRY and proof.get('pc')==event['pc']):
            raise NeedInput('descriptor_target_authentication',target=ENTRY,pc=event['pc'])
        if len(event['args'])!=4:raise ValueError('descriptor method requires four register arguments')
        return get_physical_segment(st,*event['args'],stack_pointer=stack_pointer,library=library)
    state.service_provider=dispatch


def main(state_file,library,output,descriptor,offset,length_pointer,options,stack_pointer):
    state=State.from_json(json.loads(state_file.read_text()))
    try:
        value=get_physical_segment(state,descriptor,offset,length_pointer,options,
            stack_pointer=stack_pointer,library=library)
        result=dict(status='returned',address=hex(value))
    except NeedInput as exc:result=dict(status='needs_input',required=exc.detail)
    result['trace']=state.trace
    result['memory']=[dict(address=hex(a),data_hex=bytes([v]).hex())for a,v in sorted(state.memory.items())]
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items()if k not in ('trace','memory')}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('state-file','library','output'):parser.add_argument('--'+name,type=Path,required=True)
    for name in ('descriptor','offset','length-pointer','options','stack-pointer'):
        parser.add_argument('--'+name,type=number,required=True)
    main(**vars(parser.parse_args()))
