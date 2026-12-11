"""One actual request-loop caller, with genuine peripheral metadata lookup."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import inspect
import json
from pathlib import Path
import subprocess
import capstone
from research.avd.locate import macho,map_va
from . import acquire,release,lifecycle,check as previous

B=release.B
ENTRY,END,BARRIER=B+0x93d98,B+0x93e10,B+0x93e0c
FLAGS,COUNT,TABLE=B+0xa53f8,B+0xa7e38,B+0x594d0
PHYSICAL,TABLE_BASE,PTE,STACK=0x180004000,B+0x140000,B+0x130000,previous.STACK
SP=STACK+0x200


def bind(payload):
    words,rows=acquire.bind(payload);raw=Path(payload).read_bytes();image=macho(raw)
    offset=map_va(image,ENTRY,END-ENTRY)
    caller=[dict(pc=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
        for i in capstone.Cs(capstone.CS_ARCH_ARM64,0).disasm(raw[offset:offset+END-ENTRY],ENTRY)]
    assert len(caller)==30
    words.update({r['pc']-B:(int.from_bytes(bytes.fromhex(r['bytes']),'little'),r['mnemonic']+' '+r['operands'])for r in caller})
    assert words[0x93dbc][1]=='bl #0xfffffff02708c2c8'
    assert words[0x93e04][1]=='bl #0xfffffff02708c4f0'
    return words,rows+caller


class Architecture(acquire.Architecture):
    def barrier_at(self,pc,text):
        assert(pc,text)==(BARRIER,'dsb ishst')
        raise release.Missing(kind='barrier_scope',pc=pc,reason='NEED_EXPLICIT_DSB_ISHST_COMPLETION_DOMAIN')
class Route(acquire.Route):
    def __init__(self,memory,frame,words,*,key_profile):
        super().__init__(memory,frame,words,key_profile=key_profile)
        self.a=Architecture(self,words,key_profile)
    def acquire_read(self,pc,address,width):
        # OrderedMemory's completed-acquire API already returns an integer.
        return self.m.acquire_read(pc,address,width)


def original(words,memory,frame,profile):
    source=inspect.getsource(previous.original)
    source=source.replace('if pc==DIAGNOSTIC:', 'if pc in(DIAGNOSTIC,acquire.DIAGNOSTIC):')
    source=source.replace("reason='NEED_NONRETURNING_DIAGNOSTIC_SERVICE_94A84'", "reason='NEED_NONRETURNING_DIAGNOSTIC_SERVICE'")
    source=source.replace('(*data,RETURN,DIAGNOSTIC)', '(*data,RETURN,DIAGNOSTIC,acquire.DIAGNOSTIC)')
    source=source.replace("        if pc==RELEASE_ADD:",
        "        if pc==BARRIER:\n"
        "            halt(dict(kind='barrier_scope',pc=pc,reason='NEED_EXPLICIT_DSB_ISHST_COMPLETION_DOMAIN'));return\n"
        "        if pc==B+0x8c330 and not need(pc,get('x9'),8):return\n"
        "        if pc in(acquire.ADD,acquire.CAS,acquire.LOAD,acquire.LOAD_DIAGNOSTIC):\n"
        "            if not need(pc,get('x0'),2):return\n"
        "        if pc==RELEASE_ADD:")
    source=source.replace("('memory','write_backing','release_authority','pac_authority')", "('memory','write_backing','release_authority','pac_authority','barrier_scope')")
    source=source.replace('>=100','>=300').replace('count=100','count=300')
    scope=dict(previous.__dict__,acquire=acquire,BARRIER=BARRIER)
    exec(compile(source,__file__+':raw_original','exec'),scope)
    return scope['original'](words,memory,frame,profile)


def execute(route):
    result=acquire.call(route,route.s['pc'],previous.RETURN)
    if result['stop']['kind']=='barrier_scope':result['retired_instructions']-=1
    return result


def restore(path,words):
    saved,document=lifecycle.restore(path,words)
    route=Route(saved.backing,saved.s,words,key_profile=document['key_profile'])
    route.domain.events=saved.domain.events
    route.a.pac_provider.active_context=document['active_context']
    return route,document


def compare(model,raw,memory):
    events=[dict(e,kind='read')if e['kind']=='completed-acquire'else e for e in model['events']]
    lifecycle.compare(dict(model,events=events),raw,memory)


def run(payload,output):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    if(out/'checks.json').exists():
        result=json.loads((out/'checks.json').read_text());assert result['status']=='PASS'
        print(json.dumps(dict(status='PASS',cached=True,new_cases=result['new_cases'],new_retired_instructions=result['new_retired_instructions'])));return result
    if not(out/'experiment.json').exists():
        previous.write(out/'experiment.json',dict(hypothesis='real caller93dbc obtains the metadata pointer by target peripheral-region lookup, reads kind93dc0 and calls actual release93e04 without host metadata intervention',
            expected='nonmatching first region then real second-region match; first undefined hardware completion stops DSB93e0c',
            reject='host-produced metadata pointer, count reset, native BootArgs/world substitution or implied barrier completion',
            scope='inner request function93c60 loop component at93d98 with explicit live-register/PTE-slot/region-table ABI',old_cases_reexecuted=0))
    previous.write(out/'experiment-peripheral-no-reference.json',dict(
        observed='saved original shared-peripheral target reaches8c39c outside-range return without8c3a4; release kind8 decrements4->2',
        hypothesis='peripheral lookup bypasses main-region acquisition; kind25 release bypass preserves its counter, while explicit kind8 exposes unmatched release',
        expected='real two-record query and caller BLs execute in both cases; first hardware completion remains strict93e0c',
        prior_counter_increase_hypothesis='REFUTED_BY_ORIGINAL_TARGET',prior_target='shared-peripheral-target.json'))
    words,rows=bind(payload)
    previous.write(out/'source.json',dict(payload=str(payload),caller_function=B+0x93c60,component_entry=ENTRY,stop=BARRIER,
        actual_calls=[dict(pc=B+0x93dbc,target=acquire.ENTRY),dict(pc=B+0x93e04,target=release.ENTRY)],
        words=rows,caller_words=30,peripheral_globals=dict(flags=FLAGS,count=COUNT,table=TABLE),
        scope='explicit partially entered request-loop function ABI; upstream current-context/translation93ad0/8c570 not executed',
        physical=PHYSICAL,pte=PTE,region_table=TABLE_BASE,
        native_boot_or_world_replaced=False))
    subprocess.run(['gcc','-std=c11','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_suffix('.c')),'-o',str(out/'request_caller.so')],check=True)
    lib=C.CDLL(str((out/'request_caller.so').resolve()))
    class Reference(C.Structure):
        _fields_=[(n,C.c_uint32)for n in('status','index','searched','before','acquired','after','kind')]+[('metadata',C.c_uint64),('next_pte',C.c_uint64)]
    lib.request_metadata.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64,C.c_int,C.POINTER(Reference)]
    checks=[]
    for name,kind,control,flags_present in [('shared-peripheral',8,4,True),('bypass-peripheral-kind25',25,4,True),('missing-region-flags',25,4,False)]:
        if(out/(name+'-checks.json')).exists():checks.append(json.loads((out/(name+'-checks.json')).read_text()));continue
        table=bytearray(32)
        for index,start in enumerate([(PHYSICAL>>14)-1,PHYSICAL>>14]):
            table[index*16:index*16+3]=(control if index else 10).to_bytes(2,'little')+bytes([kind])
            table[index*16+8:index*16+12]=start.to_bytes(4,'little');table[index*16+12:index*16+14]=(1 if index==0 else 2).to_bytes(2,'little')
        data={B+p+j:v for p,(w,_)in words.items()for j,v in enumerate(w.to_bytes(4,'little'))}
        def put(a,value,n=8):data.update({a+j:v for j,v in enumerate(value.to_bytes(n,'little'))})
        put(acquire.LOW,lifecycle.PA_LOW);put(acquire.HIGH,lifecycle.PA_HIGH)
        put(B+0x594c8,2,4);put(TABLE,TABLE_BASE);put(COUNT,2,4)
        if flags_present:put(FLAGS,0)
        data.update({TABLE_BASE+j:v for j,v in enumerate(table)})
        data.update({STACK+j:0xa5 for j in range(0x400)})
        descriptor=PHYSICAL|3;put(PTE,descriptor);put(SP+0x68,PTE)
        f=dict(x=[0xb1c00000+j*0x101 for j in range(31)],q=[bytes([j+1])*16 for j in range(32)],pc=ENTRY,sp=SP,nzcv=10,fpcr=0,fpsr=0)
        f['x'][21]=1;f['x'][30]=previous.RETURN
        memory=acquire.Memory(data,[(STACK,STACK+0x400),(TABLE_BASE,TABLE_BASE+32)],
            acquire_contract='same-domain synchronous acquire',release_contract='same-domain synchronous release')
        profile=previous.key_profile();initial=dict(memory=previous.pack(memory.bytes),frame=release.encode_frame(f),profile=profile)
        target_path=out/(name+'-target.json')
        if target_path.exists():
            document=json.loads(target_path.read_text());assert document['input']==initial
            raw=document['result'];raw['memory']=previous.unpack(raw['memory']);raw['frame']['q']=[bytes.fromhex(v)for v in raw['frame']['q']]
        else:
            raw=original(words,memory,copy.deepcopy(f),profile)
            previous.write(target_path,dict(input=initial,result=dict(raw,memory=previous.pack(raw['memory']),frame=release.encode_frame(raw['frame']))))
        route=Route(memory,f,words,key_profile=profile)
        model=execute(route)
        path=out/(name+'-checkpoint.json')
        lifecycle.save(path,route,model,stage='actual-request-loop',caller_function=B+0x93c60,component_entry=ENTRY,
            software_region_table=True,hardware_completion_known=False)
        compare(model,raw,memory)
        buffer=C.create_string_buffer(bytes(table),32);reference=Reference()
        lib.request_metadata(buffer,TABLE_BASE,PTE,descriptor,flags_present,C.byref(reference))
        assert buffer.raw[:32]==bytes(memory.bytes[TABLE_BASE+j]for j in range(32))
        assert int.from_bytes(bytes(memory.bytes[SP+0x68+j]for j in range(8)),'little')==reference.next_pte
        if flags_present:
            assert reference.status==2 and reference.metadata==TABLE_BASE+16 and reference.index==1 and reference.searched==2
            assert model['stop']==dict(kind='barrier_scope',pc=BARRIER,reason='NEED_EXPLICIT_DSB_ISHST_COMPLETION_DOMAIN')
            assert f['x'][0]==reference.metadata
            assert [e['pc']for e in model['trace']].count(B+0x93dbc)==1
            assert [e['pc']for e in model['trace']].count(B+0x93e04)==1
            assert len([e for e in route.domain.events if e['kind']=='atomic'and e['pc']==acquire.ADD])==0
            assert len([e for e in route.domain.events if e['kind']=='read'and e['pc']==B+0x8c4b4 and e['address']!=e['pc']])==2
        else:assert reference.status==1 and model['stop']['pc']==B+0x8c330
        restored,document=restore(path,words)
        assert restored.s==f and restored.backing.bytes==memory.bytes and restored.a.pac_provider.active_context==route.a.pac_provider.active_context
        checks.append(dict(name=name,status='PASS',new_retired_instructions=model['retired_instructions'],kind=kind,
            control_before=control,control_final=int.from_bytes(bytes(memory.bytes[TABLE_BASE+16+j]for j in range(2)),'little'),
            produced_metadata=reference.metadata,regions_searched=reference.searched,stop=model['stop'],
            main_region_reference_acquired=False,
            raw_Frame_RAM_ordered_effects_equal=True,independent_C_equal=True,checkpoint_restored=True,checkpoint=str(path)))
        previous.write(out/(name+'-checks.json'),checks[-1])
    result=dict(status='PASS',new_cases=len(checks),new_retired_instructions=sum(c['new_retired_instructions']for c in checks),
        old_cases_reexecuted=0,caller_function=B+0x93c60,component_entry=ENTRY,checks=checks,
        upstream_context_and_page_walk_not_executed=True,native_boot_or_world_replaced=False)
    previous.write(out/'checks.json',result);print(json.dumps(result,indent=2));return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--payload',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    run(**vars(p.parse_args()))
