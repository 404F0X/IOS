"""Target 8c2c8 metadata acquisition paired with the actual 8c4f0 release."""
from __future__ import annotations
import copy
import inspect
from pathlib import Path
from types import SimpleNamespace
import capstone
from research.avd.locate import macho,map_va
from research.sptm import startup
from research.sptm.owner_pac import OwnerPACArch,OwnerPACError
from . import release

B=release.B
ENTRY,END=B+0x8c2c8,release.ENTRY
ADD,CAS,LOAD=B+0x8c3a4,B+0x8c454,B+0x8c460
LOAD_DIAGNOSTIC=B+0x8c3ec
DIAGNOSTIC=B+0x94a64
LOW,HIGH,METADATA_BASE=B+0x5bb40,B+0x5bb48,B+0x594e0


def bind(payload):
    raw=Path(payload).read_bytes();image=macho(raw);offset=map_va(image,ENTRY,END-ENTRY)
    rows=[dict(pc=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
        for i in capstone.Cs(capstone.CS_ARCH_ARM64,0).disasm(raw[offset:offset+END-ENTRY],ENTRY)]
    assert len(rows)==138 and rows[0]['bytes']=='7f2303d5'
    words,release_rows=release.bind(payload)
    words.update({r['pc']-B:(int.from_bytes(bytes.fromhex(r['bytes']),'little'),r['mnemonic']+' '+r['operands'])for r in rows})
    assert words[ADD-B][1]=='ldaddah w8, w8, [x0]'
    assert words[CAS-B][1]=='cash w10, w9, [x0]'
    return words,rows+release_rows


class Memory(release.Memory):
    def __init__(self,*args,acquire_contract,**kwargs):
        super().__init__(*args,**kwargs);self.acquire_contract=acquire_contract
    def need_acquire(self,pc,address):
        if self.acquire_contract!='same-domain synchronous acquire':
            raise release.Missing(kind='acquire_authority',pc=pc,address=address,width=2)
    def atomic(self,pc,op,address,width,expected,desired,order):
        if pc==release.RELEASE_ADD:return super().atomic(pc,op,address,width,expected,desired,order)
        assert width==2
        if pc==ADD:
            assert(op,order)==('LDADDAH','acquire');self.need_acquire(pc,address)
        else:assert(pc,op,order)==(CAS,'CASH','relaxed')
        old=int.from_bytes(self.read(pc,address,2),'little')
        if pc==ADD:self.write(pc,address,((old+desired)&0xffff).to_bytes(2,'little'))
        else:
            # Unicorn's original CASH performs an unchanged writeback on a
            # failed comparison; retain that observable serial-bus operation.
            self.write(pc,address,((desired if old==expected else old)&0xffff).to_bytes(2,'little'))
        return old


class Architecture(release.Architecture):
    function_entries=(ENTRY-B,release.ENTRY-B)
    def __init__(self,route,words,key_profile):
        super().__init__(route,words,key_profile)
        class PAC(OwnerPACArch):
            SITES={ENTRY:0xd503237f,B+0x8c3e4:0xd65f0fff,release.ENTRY:0xd503237f,B+0x8c554:0xd65f0fff}
            def pac(self,pc,state,operation):
                self.SIGN_PC=ENTRY if pc<release.ENTRY else release.ENTRY
                return super().pac(pc,state,operation)
        self.pac_provider=PAC(None,route.m,route.s,config=key_profile)
    def authenticate_return(self,pc,entry,*,combined):
        assert entry in self.function_entries and combined
        return self.pac_provider.pac(pc,self.route.s,'RETAB')
    def acquire_add_half(self,pc,word,address,value):
        assert pc==ADD and self.code_words[pc-B][0]==word
        return self.route.m.atomic(pc,'LDADDAH',address,2,None,value&0xffff,'acquire')
    def compare_exchange_half(self,pc,word,address,expected,desired):
        assert pc==CAS and self.code_words[pc-B][0]==word
        return self.route.m.atomic(pc,'CASH',address,2,expected&0xffff,desired&0xffff,'relaxed')
    def acquire_load_half(self,pc,word,address):
        assert pc in(LOAD,LOAD_DIAGNOSTIC)and self.code_words[pc-B][0]==word
        self.route.backing.need_acquire(pc,address)
        with self.route.domain.serial_section():
            value=self.route.m.read(pc,address,2)
            self.route.domain._record(self.route.m.actor,'target-acquire-load',pc,address,2,order='acquire',value=value.hex())
            return int.from_bytes(value,'little')
    def sign_code_pointer(self,pc,word,pointer,modifier,state):
        raise release.Missing(kind='boundary',pc=pc,reason='NEED_EXPLICIT_SAME_WORLD_APIA_CONTEXT')


class Route(release.Route):
    def __init__(self,memory,state,words,*,key_profile):
        super().__init__(memory,state,words,key_profile=key_profile)
        self.a=Architecture(self,words,key_profile)
    def acquire_read(self,pc,address,width):return int.from_bytes(self.m.acquire_read(pc,address,width),'little')


def interpreter():
    source=inspect.getsource(startup.execute);needle="            elif op=='ldaddh':"
    assert source.count(needle)==1
    source=source.replace('if pc in (0x94a44, 0x94a84):','if pc in (0x94a44, 0x94a64, 0x94a84):')
    source=source.replace(needle,
        "            elif op=='ldaddah':put(args[1],arch.acquire_add_half(B+pc,word,address(args[2])[0],val(args[0])))\n"
        "            elif op=='cash':put(args[0],arch.compare_exchange_half(B+pc,word,address(args[2])[0],val(args[0]),val(args[1])))\n"
        "            elif op=='ldarh':put(args[0],arch.acquire_load_half(B+pc,word,address(args[1])[0]))\n"
        "            elif op=='ldaddlh':put(args[1],arch.release_add_half(B+pc,word,address(args[2])[0],val(args[0])))\n"
        "            elif op=='stlrh':arch.release_store_half(B+pc,word,address(args[1])[0],val(args[0]))\n"+needle)
    scope=dict(startup.__dict__)
    scope['event5']=SimpleNamespace(_diagnostic=lambda r,t,pc:r.stop(pc,'NEED_NONRETURNING_DIAGNOSTIC_SERVICE'))
    exec(compile(source,__file__+':existing_executor','exec'),scope);return scope['execute']


def call(route,entry,return_pc):
    """One explicit function call; same route/domain/memory across both calls."""
    assert route.s['pc']==entry
    first=len(route.a.trace);event_first=len(route.domain.events);incoming=copy.deepcopy(route.s)
    try:
        interpreter()(route,None,entry-B,return_pc=return_pc)
        stop=dict(kind='returned',pc=route.s['pc'])
    except release.Missing as exc:stop=exc.detail
    except OwnerPACError as exc:stop=dict(kind='pac_authority',pc=exc.pc,reason=exc.why)
    trace=route.a.trace[first:]
    blocked=stop['kind']in('memory','write_backing','acquire_authority','release_authority','pac_authority')
    return dict(frame=route.s,incoming_frame=incoming,stop=stop,trace=trace,
        retired_instructions=len(trace)-int(blocked),events=route.domain.events[event_first:],
        pac_events=route.a.pac_provider.events,active_context=route.a.pac_provider.active_context)
