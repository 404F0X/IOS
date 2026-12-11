"""Strict same-Bus mapping continuation; explicit descriptor ABI, no fake VA."""
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
import send as s
import interrupt_lock as irq
import pipeline as p
import mapping
from mapping_target import INIT_FIELDS
from make_mapping_target import B, MAKE, BASE, INITIALIZE


class EmptyPeer:
    addresses = ()
    def snapshot(self):
        return {}


class State(irq.State):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.peer = EmptyPeer()
        # Reuse the established Unicorn checker's mapped-address inventory;
        # no peer is run and no firmware-derived runtime bytes are populated.
        self.peer.addresses = tuple(int(row['address'],16)
            for row in self.source.get('immutable_inputs',[]))

    def load(self, address, width, pc):
        for row in self.source.get('immutable_inputs', []):
            if (address, width, pc) == (int(row['address'],16),
                    len(bytes.fromhex(row['data_hex'])), int(row['pc'],16)):
                value = int.from_bytes(bytes.fromhex(row['data_hex']), 'little')
                self.trace.append(dict(op='load',pc=pc,address=address,width=width,
                    value=value,source='actual immutable target image constant'))
                return value
        return super().load(address, width, pc)

    def authenticate(self, key, raw, modifier, pc):
        result, ok = s.authenticate48(raw,modifier,*p.LAB_KEYS[key],algorithm='qarma5',version='base')
        if not ok:
            raise s.NeedInput('pointer_authentication_failure',pc=pc,key=key,raw=raw,modifier=modifier)
        self.trace.append(dict(op='authentication_input',pc=pc,key=key,raw=raw,
            modifier=modifier,result=result,source='explicit software LAB keys'))
        return result


def build_readable(output):
    here=Path(__file__).resolve().parent
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(output),str(here/'make_mapping.c'),str(here/'mapping.c')],check=True)
    return output


def restore(path,source,artifacts,*,prefix='new explicit descriptor method ABI;'):
    """Restore only this component's exact stopped RAM/Frame and LAB profile."""
    with gzip.open(path,'rt') as stream:saved=json.load(stream)
    if not saved.get('LAB','').startswith(prefix):
        raise ValueError('own mapping continuation checkpoint required')
    keys={key:tuple(int(v,16) for v in pair)
        for key,pair in saved['software_LAB_keys'].items()}
    if keys!=p.LAB_KEYS:raise ValueError('different software PAC profile')
    state=State(source=source,architecture=saved['architecture'],proofs=saved['proofs'])
    for row in saved['memory']:
        address=int(row['address'],16)
        for n,byte in enumerate(bytes.fromhex(row['data_hex'])):
            if address+n in state.memory:raise ValueError('overlapping checkpoint memory')
            state.memory[address+n]=byte
    state.trace,state.arch_events=saved['trace'],saved['arch_events']
    abi=s.load_abi(artifacts);frame=abi.Frame();old=saved['frame']
    frame.x[:]=[int(v,16) for v in old['x']]
    for key in ('sp','pc','nzcv','detail'):setattr(frame,key,int(old[key],16))
    frame.error=old['error']
    C.memmove(C.addressof(frame.q),bytes.fromhex(old['q']),C.sizeof(frame.q))
    return saved,state,abi,frame


def readable(state,entry,args,library):
    failure=[];exceptions=[]
    def protect(fn,out=None):
        try:
            value=fn()
            if out is not None:out[0]=value
            return 1
        except s.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.READ
    def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
    @s.WRITE
    def write(ctx,pc,a,n,value):return protect(lambda:state.store(a,n,value,pc))
    @s.AUTH
    def auth(ctx,pc,key,raw,modifier,out):
        return protect(lambda:state.authenticate('IA' if key else 'DA',raw,modifier,pc),out)
    @s.CALL
    def call(ctx,pc,target,n,argv,out):
        def perform():
            if pc!=B+0x865d734 or target!=MAKE:
                raise s.NeedInput('service',pc=pc,target=target,args=list(argv[:n]))
            result=readable(state,MAKE,list(argv[:n]),library)
            if result['required']:raise s.NeedInput(**result['required'])
            if result['status']!=1:raise s.NeedInput('code_continuation',pc=result['stop_pc'])
            return result['x0']
        return protect(perform,out)
    env=s.Environment(None,read,write,auth,call);result=mapping.Result()
    lib=C.CDLL(str(library))
    if entry==INIT_FIELDS:name='asc_init_fields';values=args[:7]
    elif entry==MAKE:name='sep_general_mapping';values=args[:7]
    elif entry==BASE:name='sep_base_mapping_prefix';values=[args[3],args[5]]
    elif entry==INITIALIZE:name='sep_memory_initialize';values=[]
    else:raise ValueError('unsupported entry')
    method=getattr(lib,name)
    method.argtypes=[C.POINTER(s.Environment)]+[s.U]*len(values)+[C.POINTER(mapping.Result)]
    status=method(C.byref(env),*values,C.byref(result))
    if exceptions:raise exceptions[0]
    return dict(status=status,required=failure[0] if failure else None,
        x0=result.x0,stop_pc=result.stop_pc)
