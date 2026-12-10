"""Source-backed mapping controls on a supplied strict SEP State/Bus."""
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
import send as common
from mapping_target import B,MAP_DEVICE,GET_DEVICE,DESC_MAP,CREATE,GET_VA,PHYSICAL,INIT_FIELDS,CONSUME,PUBLISH,SYMBOL

CALLS={0x86012C0:(2,'provider getDeviceMemoryWithIndex virtual +3c8'),
    0x86012FC:(2,'descriptor map virtual +e8'),0x8601350:(2,'provider property query virtual +108'),
    0x860137C:(1,'array getMetaClass virtual +38'),0x86013E8:(2,'OSArray getObject virtual +118'),
    0x865E3E0:(1,'descriptor getLength virtual +b0'),0x865E40C:(6,'createMappingInTask tail call'),
    0x865D624:(1,'descriptor getLength virtual +b0'),0x865D640:(3,'IOMemoryMap class-zone allocation'),
    0x865D668:(4,'IOMemoryMap typed allocation'),0x86670D8:(1,'IOGeneralMemoryDescriptor metaclass alloc virtual +68'),
    0x8667130:(7,'physical descriptor initWithOptions virtual +78'),0x866715C:(1,'failed descriptor release'),
    0x865D734:(7,'descriptor makeMapping virtual +100'),0x884CE04:(1,'IOMemoryMap getVirtualAddress virtual +78'),
    0x884D4BC:(0,'null mapping assertion'),0x884D4C0:(0,'null virtual address assertion'),
    0x861A57C:(1,'IODeviceMemory key OSSymbol::withCStringNoCopy')}


class State(common.State):
    def call(self,pc,target,args,sp):return external(self,pc,target,args)


class Architecture(common.Architecture):
    def operation(self,pc,word,pointer,modifier):
        if self.sites[pc][1]!='autibsp':return super().operation(pc,word,pointer,modifier)
        assert self.sites[pc][0]==word
        lo,hi=self.keys['IB'];value,matched=common.authenticate48(pointer,modifier,lo,hi,algorithm='qarma5',version='base')
        if not matched:raise KeyError(('LAB return authentication',hex(pc)))
        self.events.append(dict(pc=hex(pc),operation='autibsp',software_LAB=True,native_key=False));return value


def external(state,pc,target,args):
    argc,role=CALLS[pc-B];request=dict(pc=pc,target=target,args=list(args)[:argc],role=role)
    state.trace.append(dict(op='external_call',**request))
    if state.external_provider is None:raise common.NeedInput('service',**request)
    value=state.external_provider(state,request)
    if value is None:raise common.NeedInput('service',**request)
    return value&((1<<64)-1)


class Result(C.Structure):_fields_=[('x0',common.U),('stop_pc',common.U)]


def restore(path,source,artifacts):
    """Restore the exact own-component stopped Frame/RAM and explicit LAB keys."""
    with gzip.open(path,'rt')as stream:saved=json.load(stream)
    if not saved.get('LAB','').startswith('independent SEP mapping component ABI;'):
        raise ValueError('own SEP mapping checkpoint required')
    state=State(source=source,proofs=saved['proofs']);state.trace=saved['trace']
    for block in saved['memory']:
        address=int(block['address'],16)
        for n,byte in enumerate(bytes.fromhex(block['data_hex'])):
            if address+n in state.memory:raise ValueError('overlapping checkpoint RAM')
            state.memory[address+n]=byte
    abi=common.load_abi(artifacts);frame=abi.Frame();old=saved['frame']
    frame.x[:]=[int(value,16)for value in old['x']]
    frame.sp,frame.pc,frame.nzcv=(int(old[key],16)for key in('sp','pc','nzcv'))
    frame.error,frame.detail=int(old['error']),int(old['detail'],16)
    C.memmove(C.addressof(frame.q),bytes.fromhex(old['q']),C.sizeof(frame.q))
    keys={key:tuple(int(value,16)for value in pair)for key,pair in saved['software_LAB_keys'].items()}
    return saved,state,abi,frame,keys


def build_readable(output):
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(output),
                    str(Path(__file__).with_suffix('.c'))],check=True);return output


def readable(state,entry,args,incoming_sp,*,library,budget=1000):
    failure=[];exceptions=[];lib=C.CDLL(str(library));U=common.U
    def protect(fn,out):
        try:out[0]=fn();return 1
        except common.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @common.READ
    def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
    @common.WRITE
    def write(ctx,pc,a,n,value):
        try:state.store(a,n,value,pc);return 1
        except common.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @common.AUTH
    def auth(ctx,pc,key,raw,modifier,out):return protect(lambda:state.authenticate('IA'if key else'DA',raw,modifier,pc),out)
    @common.CALL
    def call(ctx,pc,target,n,arguments,out):
        def perform():
            argv=list(arguments[:n])
            if target in(MAP_DEVICE,GET_DEVICE,DESC_MAP,CREATE,GET_VA,PHYSICAL):
                if pc!=B+0x865E40C and not any(row.get('op')=='authentication_input'and row.get('pc')==pc
                    and row.get('key')=='IA'and row.get('result')==target for row in state.trace[-2:]):
                    raise ValueError('virtual dispatch requires an observed authenticated target')
                depth=0
                if entry in(MAP_DEVICE,GET_DEVICE)and pc not in(B+0x86012FC,B+0x86013E8):depth=0x20
                if entry==DESC_MAP and pc!=B+0x865E40C:depth=0x30
                if entry==PHYSICAL:depth=0x40
                nested=readable(state,target,argv,incoming_sp-depth,library=library,budget=budget)
                if nested['required']:raise common.NeedInput(**nested['required'])
                if nested['status']!=1:raise common.NeedInput('code_continuation',pc=nested['stop_pc'])
                return nested['x0']
            return external(state,pc,target,argv)
        return protect(perform,out)
    env=common.Environment(None,read,write,auth,call);result=Result()
    if entry==MAP_DEVICE:name='asc_map_device';values=list(args[:3])
    elif entry==GET_DEVICE:name='asc_get_device';values=list(args[:2])+[budget]
    elif entry==DESC_MAP:name='asc_descriptor_map';values=list(args[:2])
    elif entry==CREATE:name='asc_create_prefix';values=list(args[:6])
    elif entry==GET_VA:name='asc_get_va';values=[args[0]]
    elif entry==PHYSICAL:name='asc_physical_descriptor';values=list(args[:4])+[incoming_sp]
    elif entry==INIT_FIELDS:name='asc_init_fields';values=list(args[:7])
    elif entry==CONSUME:name='asc_consume_mapping';values=list(args[:2])
    elif entry==PUBLISH:name='asc_publish_va_failure';values=list(args[:2])
    elif entry==SYMBOL:name='asc_device_key_producer';values=[]
    else:raise ValueError('unsupported explicit mapping component ABI')
    fn=getattr(lib,name);fn.argtypes=[C.POINTER(common.Environment)]+[U]*len(values)+[C.POINTER(Result)]
    status=fn(C.byref(env),*values,C.byref(result))
    if exceptions:raise exceptions[0]
    return dict(status=status,required=failure[0]if failure else None,x0=result.x0,stop_pc=result.stop_pc)
