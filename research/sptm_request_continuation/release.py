"""Target SPTM 8c4f0 frame-metadata release, on caller-owned state/memory.

The exact 32 words execute through the existing SPTM interpreter. Only the
two newly required release operations extend its host architectural ABI.
"""
from __future__ import annotations
import copy
import inspect
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import capstone
from research.sptm import startup
from research.sptm.owner_pac import OwnerPACArch,OwnerPACError
from research.sptm.ordered_memory import SerialOrderDomain,OrderedMemory
from research.avd.locate import macho,map_va

B=0xfffffff027000000
ENTRY,END,DIAGNOSTIC=B+0x8c4f0,B+0x8c570,B+0x94a84
RELEASE_ADD,RELEASE_ZERO=B+0x8c538,B+0x8c558


class Missing(Exception):
    def __init__(self,**detail):self.detail=detail


def bind(payload):
    """Read the closed body through its return/diagnostic and next PAC entry."""
    raw=Path(payload).read_bytes();image=macho(raw);cursor=32;blob=None
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,size=struct.unpack_from('<II',raw,cursor)
        if command==0x26:
            offset,length=struct.unpack_from('<II',raw,cursor+8);blob=raw[offset:offset+length]
        cursor+=size
    # This stripped SPTM image has no LC_FUNCTION_STARTS. The entire bounded
    # CFG has one RETAB and one nonreturning diagnostic BL; the next PACIBSP
    # starts at8c570. Never import the neighbouring function as an epilogue.
    assert blob is None
    assert int.from_bytes(raw[map_va(image,ENTRY,4):map_va(image,ENTRY,4)+4],'little')==0xd503237f
    assert int.from_bytes(raw[map_va(image,END,4):map_va(image,END,4)+4],'little')==0xd503237f
    offset=map_va(image,ENTRY,END-ENTRY)
    rows=[dict(pc=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
        for i in capstone.Cs(capstone.CS_ARCH_ARM64,0).disasm(raw[offset:offset+END-ENTRY],ENTRY)]
    assert len(rows)==32
    for row in rows:
        if row['mnemonic']in('b','b.ne','b.eq','tbz','tbnz','bl'):
            target=int(row['operands'].rsplit('#',1)[1],16)
            assert ENTRY<=target<END or (row['pc']==B+0x8c56c and target==DIAGNOSTIC)
    words={r['pc']-B:(int.from_bytes(bytes.fromhex(r['bytes']),'little'),r['mnemonic']+' '+r['operands'])for r in rows}
    return words,rows


class Memory:
    """Sparse validity plus explicit writable extents; no implicit image/BSS0."""
    def __init__(self,bytes_by_address,writable,*,release_contract):
        self.bytes=bytes_by_address;self.writable=tuple(map(tuple,writable))
        self.release_contract=release_contract
    def read(self,pc,address,width):
        missing=next((address+j for j in range(width)if address+j not in self.bytes),None)
        if missing is not None:raise Missing(kind='memory',pc=pc,address=address,width=width,first_missing=missing)
        return bytes(self.bytes[address+j]for j in range(width))
    def write(self,pc,address,value):
        if not any(lo<=address and address+len(value)<=hi for lo,hi in self.writable):
            raise Missing(kind='write_backing',pc=pc,address=address,width=len(value))
        self.bytes.update({address+j:v for j,v in enumerate(value)})
    def atomic(self,pc,op,address,width,expected,desired,order):
        assert(pc,op,width,order)==(RELEASE_ADD,'LDADDLH',2,'release')
        if self.release_contract!='same-domain synchronous release':
            raise Missing(kind='release_authority',pc=pc,address=address,width=2)
        old=int.from_bytes(self.read(pc,address,2),'little')
        self.write(pc,address,((old+desired)&0xffff).to_bytes(2,'little'));return old


class Architecture:
    function_entries=(ENTRY-B,)
    def __init__(self,route,words,key_profile):
        self.route=route;self.code_words=words;self.trace=[]
        class PAC(OwnerPACArch):
            SIGN_PC=ENTRY
            SITES={ENTRY:0xd503237f,B+0x8c554:0xd65f0fff}
        self.pac_provider=PAC(None,route.m,route.s,config=key_profile)
    def admit_compiled_fetch(self,pc,token,state):
        if state is not self.route.s:raise ValueError('different caller Frame')
        if pc-B not in self.code_words:self.route.stop(pc-B,'UNBOUND_TARGET_CODE')
        self.trace.append(dict(pc=pc,bytes=self.code_words[pc-B][0].to_bytes(4,'little').hex()))
    def set_sp(self,pc,value):self.route.s['sp']=value
    def pac(self,pc,state,operation):return self.pac_provider.pac(pc,state,operation)
    def authenticate_return(self,pc,entry,*,combined):
        assert entry==ENTRY-B and combined
        return self.pac_provider.pac(pc,self.route.s,'RETAB')
    def release_add_half(self,pc,word,address,value):
        assert(pc,word)==(RELEASE_ADD,0x78680008)
        return self.route.m.atomic(pc,'LDADDLH',address,2,None,value&0xffff,'release')
    def release_store_half(self,pc,word,address,value):
        assert(pc,word,value)==(RELEASE_ZERO,0x489ffc1f,0)
        r=self.route
        if r.backing.release_contract!='same-domain synchronous release':
            raise Missing(kind='release_authority',pc=pc,address=address,width=2)
        with r.domain.serial_section():
            r.m.write(pc,address,bytes(2))
            r.domain.target_release(actor=r.m.actor,pc=pc,address=address,width=2,
                source='actual STLRH WZR at8c558',value=0)


class Route:
    def __init__(self,memory,state,words,*,key_profile):
        self.backing=memory;self.s=state;self.x=state['x']
        self.domain=SerialOrderDomain(memory,name='explicit-frame-release-function-domain')
        self.m=OrderedMemory(memory,self.domain,actor='frame-release')
        self.a=Architecture(self,words,key_profile)
    def read(self,pc,address,width=8):return int.from_bytes(self.m.read(B+pc,address,width),'little')
    def write(self,pc,address,value,width=8):self.m.write(B+pc,address,(value&((1<<(width*8))-1)).to_bytes(width,'little'))
    def stop(self,pc,reason):raise Missing(kind='boundary',pc=B+pc,reason=reason)
    def cmp(self,a,b,bits=64):
        mask=(1<<bits)-1;a&=mask;b&=mask;v=(a-b)&mask
        self.s['nzcv']=(8 if v>>(bits-1)else 0)|(4 if not v else 0)|(2 if a>=b else 0)|(1 if((a^b)&(a^v))>>(bits-1)&1 else 0)


def interpreter():
    """Extend existing target interpreter for the two exact new release words."""
    source=inspect.getsource(startup.execute)
    needle="            elif op=='ldaddh':"
    assert source.count(needle)==1
    source=source.replace(needle,
        "            elif op=='ldaddlh':put(args[1],arch.release_add_half(B+pc,word,address(args[2])[0],val(args[0])))\n"
        "            elif op=='stlrh':arch.release_store_half(B+pc,word,address(args[1])[0],val(args[0]))\n"+needle)
    scope=dict(startup.__dict__)
    scope['event5']=SimpleNamespace(_diagnostic=lambda r,token,pc:r.stop(pc,'NEED_NONRETURNING_DIAGNOSTIC_SERVICE_94A84'))
    exec(compile(source,__file__+':existing_startup_executor','exec'),scope)
    return scope['execute']


def resume_release(memory,state,words,*,key_profile,return_pc,active_context):
    """Continue a saved function Frame with its actual saved PAC context."""
    assert ENTRY<=state['pc']<END and len(state['x'])==31 and len(state['q'])==32
    assert state['pc']==ENTRY or active_context==key_profile and active_context is not None
    route=Route(memory,state,words,key_profile=key_profile)
    route.a.pac_provider.active_context=copy.deepcopy(active_context)
    incoming=copy.deepcopy(state)
    try:
        interpreter()(route,None,state['pc']-B,return_pc=return_pc)
        stop=dict(kind='returned',pc=state['pc'])
    except Missing as exc:stop=exc.detail
    except OwnerPACError as exc:stop=dict(kind='pac_authority',pc=exc.pc,reason=exc.why)
    trace=route.a.trace
    blocked=stop['kind']in('memory','write_backing','release_authority','pac_authority')
    return dict(frame=state,stop=stop,incoming_frame=incoming,trace=trace,
        retired_instructions=len(trace)-int(blocked),events=route.domain.events,
        pac_events=route.a.pac_provider.events,active_context=route.a.pac_provider.active_context)


def release_frame(memory,state,words,*,key_profile,return_pc):
    """Mutate the supplied memory and full Frame; preserve exact strict stops."""
    assert state['pc']==ENTRY
    return resume_release(memory,state,words,key_profile=key_profile,return_pc=return_pc,active_context=None)


def encode_frame(state):
    return dict(state,q=[q.hex()for q in state['q']])


def checkpoint(memory,result,*,key_profile,return_pc):
    return dict(provenance='SPTM_FRAME_RELEASE_EXPLICIT_FUNCTION_ABI',
        memory={hex(a):v for a,v in memory.bytes.items()},writable=memory.writable,
        frame=encode_frame(result['frame']),incoming_frame=encode_frame(result['incoming_frame']),
        release_contract=memory.release_contract,key_profile=key_profile,return_pc=return_pc,
        stop=result['stop'],trace=result['trace'],retired_instructions=result['retired_instructions'],
        events=result['events'],pac_events=result['pac_events'],active_context=result['active_context'],
        native_boot_or_world_replaced=False)


def restore(path):
    value=json.loads(Path(path).read_text())
    assert value['provenance']=='SPTM_FRAME_RELEASE_EXPLICIT_FUNCTION_ABI'
    f=value['frame'];f['q']=[bytes.fromhex(v)for v in f['q']]
    memory=Memory({int(a,16):v for a,v in value['memory'].items()},value['writable'],release_contract=value['release_contract'])
    # First saved cases predate the explicit context field. Their recorded
    # successful PACIBSP event and original profile preserve the same proof.
    active=value.get('active_context')
    if 'active_context'not in value and value['pac_events']and value['pac_events'][-1]['kind']=='owner-pac-signed':
        active=value['key_profile']
    return dict(memory=memory,frame=f,key_profile=value['key_profile'],return_pc=value['return_pc'],
        active_context=active,stop=value['stop'])
