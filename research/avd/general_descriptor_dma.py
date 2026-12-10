"""DMA first-segment continuation on the descriptor's existing explicit State.

The retained default-options checkpoint owns its object, DMA buffer, stack and
PAC inputs. IOMapper::gSystem is a separate required runtime publication.
"""
import ctypes as C
import gzip
import importlib.util
import json
from pathlib import Path
import subprocess
from accessor import State,NeedInput
from general_descriptor import READ,WRITE,B

ENTRY,END,SYSTEM=B+0x86630F0,B+0x8663984,B+0xAB3F2C0


def read_checkpoint(path):
    with gzip.open(path,'rt')as stream:return json.load(stream)


def restore_checkpoint(source_checkpoint,artifact_root):
    saved=read_checkpoint(source_checkpoint)
    if not saved['LAB'].startswith('independent AVD QARMA5 profile'):
        raise ValueError('own AVD LAB checkpoint required')
    if saved['frame']['pc']!=hex(ENTRY):raise ValueError('authenticated DMA entry checkpoint required')
    state=State.from_json(dict(memory=saved['memory'],authentications=saved['authentications'],
        provenance='restored own AVD method checkpoint; source='+str(source_checkpoint)))
    path=artifact_root/'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1/adapter.py'
    spec=importlib.util.spec_from_file_location('avd_dma_retained_Frame_ABI',path)
    abi=importlib.util.module_from_spec(spec);spec.loader.exec_module(abi)
    frame=abi.Frame();frame.x[:]=[int(v,16)for v in saved['frame']['x']]
    frame.pc=int(saved['frame']['pc'],16);frame.sp=int(saved['frame']['sp'],16)
    frame.nzcv=int(saved['frame']['nzcv'],16)
    C.memmove(C.addressof(frame.q),bytes.fromhex(saved['frame']['q']),C.sizeof(frame.q))
    # error2 described the former unmapped-callee boundary, before this map.
    frame.error=frame.detail=0
    return saved,state,abi,frame


def table_from_map(map_directory):
    receipt=json.loads((map_directory/'source-receipt.json').read_text())
    table=receipt['jump_table']
    assert int(table['address'],16)==END
    data=bytes.fromhex(table['data_hex']);assert len(data)==24
    return data


def read_view(state,address,width,pc,table):
    if END<=address and address+width<=END+len(table):
        if pc!=B+0x866314C or width!=4:
            raise NeedInput('unbound_DMA_literal_read',address=address,width=width,pc=pc)
        if any(a in state.memory for a in range(address,address+width)):
            raise ValueError('immutable target jump table overlaps runtime RAM')
        value=int.from_bytes(table[address-END:address-END+width],'little')
        state.trace.append(dict(op='load',pc=pc,address=address,width=width,value=value))
        return value
    return state.load(address,width,pc)


class Environment(C.Structure):
    _fields_=[('ctx',C.c_void_p),('read',READ),('write',WRITE)]


class Result(C.Structure):
    _fields_=[('x0',C.c_uint64),('stop_pc',C.c_uint64)]


def build_library(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(path),str(Path(__file__).with_suffix('.c'))],check=True)
    return path


def first_segment(state,descriptor,selector,buffer,size,*,library,map_directory,loop_budget=1000000):
    table=table_from_map(map_directory);failure=[]
    @READ
    def read(ctx,pc,address,width,out):
        try:out[0]=read_view(state,address,width,pc,table);return 1
        except NeedInput as exc:failure.append(exc);return 0
    @WRITE
    def write(ctx,pc,address,width,value):
        try:state.store(address,width,value,pc);return 1
        except NeedInput as exc:failure.append(exc);return 0
    lib=C.CDLL(str(library));U=C.c_uint64
    lib.general_descriptor_dma_first.argtypes=[C.POINTER(Environment),U,C.c_uint32,U,
        C.c_uint32,U,C.POINTER(Result)]
    env=Environment(None,read,write);result=Result()
    status=lib.general_descriptor_dma_first(C.byref(env),descriptor,selector,buffer,size,loop_budget,C.byref(result))
    if failure:raise failure[0]
    if status==-2:raise NeedInput('DMA_loop_budget',pc=result.stop_pc,budget=loop_budget)
    if status==-3:raise NeedInput('DMA_target_continuation',pc=result.stop_pc,
        args=[descriptor,selector,buffer,size],component='first unmapped physical-range walk')
    if status!=1:raise RuntimeError('DMA callback stopped without a concrete input request')
    state.trace.append(dict(op='return',pc=B+0x8663920,x0=result.x0))
    return result.x0


def bind_first_segment(state,*,library,map_directory):
    """Compose with bind_accessor; route only its actual authenticated DMA call."""
    previous=state.service_provider
    def dispatch(st,event):
        if event['target']!=ENTRY or event['role']!='descriptor_dmaCommandOperation_first_segment':
            return None if previous is None else previous(st,event)
        proof=st.trace[-2]if len(st.trace)>1 else {}
        if not (proof.get('op')=='authentication_input'and proof.get('key')=='IA'
                and proof.get('result')==ENTRY and proof.get('pc')==event['pc']):
            raise NeedInput('DMA_target_authentication',target=ENTRY,pc=event['pc'])
        if len(event['args'])!=4:raise ValueError('DMA method requires four arguments')
        return first_segment(st,*event['args'],library=library,map_directory=map_directory)
    state.service_provider=dispatch


class Bus:
    def __init__(self,state,table):
        self.state,self.table=state,table
        self.pc=0;self.code={};self.events=[]
    def read(self,address,width):
        self.failed_beat=(address,width)
        try:return read_view(self.state,address,width,self.pc,self.table).to_bytes(width,'little')
        except NeedInput as exc:raise KeyError(exc.detail)from exc
    def write(self,address,data):
        self.failed_beat=(address,len(data))
        if any(address+n not in self.state.memory for n in range(len(data))):
            raise KeyError(('unbacked DMA store',hex(address),len(data)))
        self.state.store(address,len(data),int.from_bytes(data,'little'),self.pc)
    def emit(self,row):self.events.append(row);return True
    def atomic_begin(self):raise KeyError('unbound other-selector DMA atomic lifecycle')
    def atomic_end(self):pass


def run_maps(bus,architecture,frame,abi,map_directories,return_pc):
    engines=[];code={}
    for directory in map_directories:
        receipt=json.loads((directory/'source-receipt.json').read_text())
        words={int(w[0],16):bytes.fromhex(w[1])for f in receipt['functions']for w in f['words']}
        for address,word in words.items():
            if address in code:assert code[address]==word
        code.update(words);engines.append((words,abi.Native(bus,architecture,frame,directory/'map.so')))
    bus.code=code;visits=[]
    for _ in range(10):
        chosen=next((engine for words,engine in engines if frame.pc in words),None)
        if chosen is None:return visits
        before=int(frame.pc);stop=chosen.run(return_pc)
        visits.append(dict(entry=hex(before),exit=hex(frame.pc),error=int(frame.error),stop=stop))
        if frame.error!=2 or not any(frame.pc in words for words,engine in engines):return visits
    raise RuntimeError('DMA continuation exceeded map handoff budget')
