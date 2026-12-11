"""Resume request93e0c using existing strict synchronous completion domain."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess
from types import FunctionType
import capstone
from research.avd.locate import macho,map_va
from research.sptm import ordered_arch
from . import acquire,release,lifecycle,request_caller as parent,check as previous

B,ENTRY,END=release.B,parent.BARRIER,release.B+0x93e64
SCOPE=dict(complete=True,ordinary_accesses='same-saved-serial-RAM-synchronous-return',other_async_operations=[],
    source='explicit finite function lifecycle ABI; not native device completion')


def bind(payload):
    words,rows=parent.bind(payload);raw=Path(payload).read_bytes();image=macho(raw);offset=map_va(image,ENTRY,END-ENTRY)
    new=[dict(pc=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
        for i in capstone.Cs(capstone.CS_ARCH_ARM64,0).disasm(raw[offset:offset+END-ENTRY],ENTRY)]
    assert len(new)==22 and new[0]['bytes']=='9f3a03d5'
    words.update({r['pc']-B:(int.from_bytes(bytes.fromhex(r['bytes']),'little'),r['mnemonic']+' '+r['operands'])for r in new})
    return words,new


class RequestOrderedArch(ordered_arch.OrderedArch):
    # The existing gate is reused verbatim, with its exact target-PC constant
    # bound to this second actual DSB ISHST. No false PC is passed to it.
    barrier=FunctionType(ordered_arch.OrderedArch.barrier.__code__,
        dict(ordered_arch.__dict__,BARRIER_PC=ENTRY,BARRIER_WORD=0xd5033a9f),name='barrier')


class Architecture(parent.Architecture):
    def __init__(self,route,words,key_profile):
        super().__init__(route,words,key_profile)
        self.completion=RequestOrderedArch(None,route.m,route.s)
    def barrier_at(self,pc,text):
        if(pc,text)!=(ENTRY,'dsb ishst'):
            raise release.Missing(kind='barrier_scope',pc=pc,reason='NEED_REQUEST_FOLLOWING_BARRIER_SCOPE')
        try:self.completion.barrier(pc,'DSB_ISHST',self.route.s)
        except ordered_arch.OrderedArchError as e:
            raise release.Missing(kind='barrier_scope',pc=pc,reason=str(e))from e


def restore(path,words,*,completion_scope=None,completion_contract=None):
    route,document=parent.restore(path,words)
    assert route.s['pc']==ENTRY
    if completion_scope!=SCOPE:
        raise release.Missing(kind='barrier_scope',pc=ENTRY,reason='NEED_EXPLICIT_FINITE_PRIOR_SCOPE_INVENTORY')
    old_memory=route.m
    completed=[dict(method='atomic'if e['kind']=='atomic'else'write',pc=e['pc'],address=e['address'],
        through_sequence=e['sequence'],source='saved completed synchronous memory event')
        for e in route.domain.events if e['kind']in('write','atomic')]
    assert all(e['sequence']==i+1 for i,e in enumerate(route.domain.events))
    assert not any(e['kind']in('memory-fault','fault','barrier-fault')for e in route.domain.events)
    memory=ordered_arch.CompletionMemory(old_memory,completion_contract=completion_contract)
    # These are completion receipts for actual finished calls in the saved
    # lifecycle, not borrowed memory/results or invented device completions.
    memory.completed_stores=completed
    route.m=memory
    route.domain._record(memory.actor,'explicit-saved-scope-admitted',ENTRY,None,0,
        scope=completion_scope,completed_store_calls=len(completed),completion_contract=completion_contract,
        prior_checkpoint=str(path),native_hardware_completion=False)
    route.a=Architecture(route,words,document['key_profile'])
    route.a.pac_provider.active_context=document['active_context']
    return route,document


def execute(route):
    result=acquire.call(route,route.s['pc'],previous.RETURN)
    if result['stop']['kind']=='barrier_scope':result['retired_instructions']-=1
    return result


def restore_saved(path,words):
    """Resume this output without re-admitting or replaying its prior scope."""
    route,document=parent.restore(path,words);saved=document['completion']
    assert saved['scope']==SCOPE
    memory=ordered_arch.CompletionMemory(route.m,completion_contract=saved['contract'])
    memory.pending=copy.deepcopy(saved['pending']);memory.unresolved=copy.deepcopy(saved['unresolved'])
    memory.completed_stores=copy.deepcopy(saved['completed_stores'])
    memory.faults=copy.deepcopy(saved.get('faults',[e for e in route.domain.events if e['kind']=='memory-fault']))
    route.m=memory;route.a=Architecture(route,words,document['key_profile'])
    route.a.pac_provider.active_context=document['active_context']
    return route,document


def original(words,memory,frame,profile):
    # Raw Unicorn executes the actual DSB word under the identical declared
    # synchronous finite-domain ABI. Ordered completion is checked separately C.
    return previous.original(words,memory,frame,profile)


def run(payload,parent_checkpoint,output):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    if(out/'checks.json').exists():
        result=json.loads((out/'checks.json').read_text());assert result['status']=='PASS'
        print(json.dumps(dict(result,cached=True),indent=2));return result
    previous.write(out/'experiment.json',dict(hypothesis='existing CompletionMemory/OrderedArch DSB gate can complete the same saved finite RAM stores, then the actual next LDR exposes the first missing physical metadata base',
        expected='completed-barrier after all13 saved writes/RMW; DSB and NOP retire; first missing read stops93e14 without RAM/counter change',
        reject='NOP barrier, empty historical completion list, unknown physical metadata base filled from image or donor Bus',
        scope=SCOPE,old_cases_reexecuted=0))
    words,rows=bind(payload)
    route,document=restore(parent_checkpoint,words,completion_scope=SCOPE,completion_contract='synchronous-return')
    assert not any(acquire.METADATA_BASE+j in route.backing.bytes for j in range(8))
    # Only new immutable instruction bytes enter this same existing RAM dict.
    for r in rows:
        for j,value in enumerate(bytes.fromhex(r['bytes'])):
            address=r['pc']+j
            if address in route.backing.bytes:assert route.backing.bytes[address]==value
            else:route.backing.bytes[address]=value
    previous.write(out/'source.json',dict(payload=str(payload),parent_checkpoint=str(parent_checkpoint),entry=ENTRY,
        words=rows,reused_gate='research/sptm/ordered_arch.py:OrderedArch.barrier (same code, actual PC93e0c bound)',
        reused_completion='CompletionMemory wrapping the same original OrderedMemory/backing/domain',
        historical_completed_stores=route.m.completed_stores,scope=SCOPE,completion_contract=route.m.completion_contract))
    f=route.s;initial=copy.deepcopy(f);before=dict(route.backing.bytes);profile=document['key_profile']
    target_path=out/'target.json'
    expected_input=dict(memory=previous.pack(before),frame=release.encode_frame(f),profile=profile,scope=SCOPE,
        completion_contract=route.m.completion_contract)
    if target_path.exists():
        value=json.loads(target_path.read_text());assert value['input']==expected_input
        raw=value['result'];raw['memory']=previous.unpack(raw['memory']);raw['frame']['q']=[bytes.fromhex(v)for v in raw['frame']['q']]
    else:
        raw=original(words,route.backing,copy.deepcopy(f),profile)
        previous.write(target_path,dict(input=expected_input,result=dict(raw,memory=previous.pack(raw['memory']),frame=release.encode_frame(raw['frame']))))
    count_before=len(route.domain.events)
    result=execute(route)
    path=out/'checkpoint.json'
    lifecycle.save(path,route,dict(result,events=route.domain.events),stage='request-after-store-barrier',
        parent_checkpoint=str(parent_checkpoint),completion_scope=SCOPE,hardware_completion_known=False)
    value=json.loads(path.read_text());value['completion']=dict(contract=route.m.completion_contract,pending=route.m.pending,
        unresolved=route.m.unresolved,completed_stores=route.m.completed_stores,faults=route.m.faults,scope=SCOPE)
    previous.write(path,value)
    parent.compare(result,raw,route.backing)
    assert route.backing.bytes==before and f==dict(initial,pc=ENTRY+8)
    barriers=[e for e in result['events']if e['kind']=='completed-barrier']
    assert len(barriers)==1
    barrier=barriers[0]
    assert barrier['prior_domain_sequence']==count_before+1 and barrier['sequence']==count_before+2
    assert barrier['completed_store_calls']==len(route.m.completed_stores)==13
    assert all(c['through_sequence']<barrier['sequence']for c in route.m.completed_stores)
    assert not route.m.pending and not route.m.unresolved
    assert result['stop']==dict(kind='memory',pc=ENTRY+8,address=acquire.METADATA_BASE,width=8,first_missing=acquire.METADATA_BASE)
    subprocess.run(['gcc','-std=c11','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_suffix('.c')),'-o',str(out/'request_finish.so')],check=True)
    lib=C.CDLL(str((out/'request_finish.so').resolve()))
    class Reference(C.Structure):_fields_=[(n,C.c_uint32)for n in('status','completed_stores','retired')]+[('barrier_sequence',C.c_uint64),('next_pc',C.c_uint64)]
    lib.request_finish_prefix.argtypes=[C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64),C.c_uint,C.c_int,C.c_uint,C.c_uint,C.c_int,C.POINTER(Reference)]
    sequence=(C.c_uint64*13)(*[c['through_sequence']for c in route.m.completed_stores]);reference=Reference()
    lib.request_finish_prefix(ENTRY,count_before+1,sequence,13,1,0,0,0,C.byref(reference))
    assert(reference.status,reference.completed_stores,reference.retired,reference.barrier_sequence,reference.next_pc)==(2,13,2,barrier['sequence'],f['pc'])
    restored,saved=restore_saved(path,words)
    assert restored.s==f and restored.backing.bytes==route.backing.bytes
    assert restored.m.completed_stores==route.m.completed_stores and restored.m.faults==route.m.faults
    checks=dict(status='PASS',new_cases=1,new_retired_instructions=result['retired_instructions'],old_cases_reexecuted=0,
        actual_barrier=barrier,stop=result['stop'],raw_Frame_RAM_ordered_effects_equal=True,independent_C_equal=True,
        checkpoint_restored=True,metadata_control_preserved=2,checkpoint=str(path),scope=SCOPE,
        native_hardware_completion=False,mapping_or_TLBI_executed=False)
    assert checks['new_retired_instructions']==2
    previous.write(out/'checks.json',checks);print(json.dumps(checks,indent=2));return checks


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--payload',type=Path,required=True)
    p.add_argument('--parent-checkpoint',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    run(**vars(p.parse_args()))
