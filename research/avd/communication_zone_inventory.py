"""Ordered empty-inventory COMPONENT; the native runtime inventory stays missing.

Restores the preemption0, lock-free ancestor. No initializer is inserted into
the already-held-lock history. This component runs the real zone_create_find
writers; cold zeros are explicit input conditions, not recovered live stock.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
from pathlib import Path
import json
import re
import subprocess
import communication_zone as parent
from communication_zone_execute import execute

B=parent.B
ARRAY,COUNT,USED,LOCK=(B+n for n in (0xab60f40,0xab60f06,0xabe4490,0xabe4398))
FIRST,STRIDE=38,0xc0
PHASE=B+0x7a92e04


class Bus(parent.Bus):
    def __init__(self,inner_size,published,maximum):super().__init__(inner_size,published);self.maximum=maximum
    def write(self,pc,a,n,v):
        if any(lo<=a and a+n<=hi for lo,hi in ((ARRAY,ARRAY+self.maximum*STRIDE),(COUNT,COUNT+2),(USED,USED+2))):
            v&=(1<<(8*n))-1;parent.parent.parent.parent.put(self.memory,a,v,n)
            self.accesses.append(dict(op='write',pc=pc,address=a,width=n,value=v))
        else:super().write(pc,a,n,v)


def binding(kernel):
    im,code,rows,sizes,declarations,published,lock=parent.binding(kernel)
    for start in (0x808a2f8,0x802fb84):
        end=parent.function_end(im.raw,im.outer,B+start)
        for r in im.window(start,end-B):code[r['pc']]=bytes.fromhex(r['bytes']);rows.append(r)
    header=Path(kernel).parents[3]/'sources/xnu-xnu-10063.141.1/osfmk/kern/zalloc_internal.h'
    assert header.exists(),header
    maximum=int(re.search(r'^#define\s+MAX_ZONES\s+(\d+)',header.read_text(),re.M)[1])
    assert maximum==690
    for a,n in ((ARRAY,maximum*STRIDE),(COUNT,2),(USED,2),(LOCK,8)):
        section=next(s for image in im.images for s in image['sections']if s['va']<=a and a+n<=s['va']+s['size'])
        assert section['zero_fill'],(hex(a),section)
        for p in range(a&~4095,(a+n+4095)&~4095,4096):code.setdefault(p,b'')
    return im,code,rows,sizes,published,maximum


def restore(kernel,checkpoint):
    s=parent.parent.parent.load(checkpoint)
    assert s['provenance']=='EXPLICIT_EMPTY_INVENTORY_COMPONENT_FROM_PREEMPTION0_ANCESTOR'
    old=parent.restore(kernel,s['parent_checkpoint']);_,code,_,sizes,published,maximum=binding(kernel)
    bus=Bus(sizes['inner'],published,maximum);bus.memory=old['bus'].memory
    for d in s['memory_delta']:bus.memory.update({d['address']+j:v for j,v in enumerate(bytes.fromhex(d['bytes']))})
    return dict(bus=bus,frame=s['frame'],code=code,registers=s['registers'],
        caller_frame=s['caller_frame'],factory_frame=s['factory_frame'],input_abi=s['input_abi'],
        native_runtime_history=s['native_runtime_history'],stop=s['stop'])


def run(kernel,results_root,output,*,empty_component_inventory):
    q,out=Path(results_root),Path(output);out.mkdir(parents=True,exist_ok=True)
    assert empty_component_inventory,'requires explicit component ABI; native live inventory has not been produced'
    if (out/'checks.json').exists():
        c=parent.parent.parent.load(out/'checks.json');print(json.dumps(dict(c,cached=True),indent=2));return c
    save=parent.parent.parent.save
    history=dict(checkpoint=str(q/'avd-communication-zone/checkpoint.json.gz'),
        stop=dict(pc=B+0x808a37c,address=COUNT,width=2),preemption=1,all_zones_lock_held=True,
        source='previous464 result accepted; preserve file in place, never execute an initializer inside that held-lock Frame',
        native_live_inventory_known=False)
    save(out/'native-runtime-gap.json',history)
    save(out/'experiment.json',dict(
        hypothesis='on the preemption0 ancestor, an explicitly separate empty-inventory function environment lets actual zone_create_find initialize reserved defaults, allocate first dynamic slot, publish counts, unlock and restore preemption before its next real dependency',
        expected='target stores38 then39 to num_zones, used1,39 default-initialized descriptors; unlock/preemption0; startup_phase or later native prerequisite stays strict',
        reject='late initialization under held lock, claim cold0 is actual runtime, migrate donor zone RAM or supply phase/BootArgs/VM capacity',
        provenance='synthetic empty-inventory COMPONENT; native live inventory gap preserved separately',
        new_input='same ancestor CPU/MSR publication; explicit cold C declarations for all_zones_lock/num_zones/used/zone_array',
        old_cases_reexecuted=0))
    save(out/'claude-advice.json',dict(tool='claude_query',maxTurns=1,scope='summary-only; no repository/tools/code',
        adopted=['return to preemption0 ancestor; do not insert zone_init under held lock',
            'use real zone_create_find reserved-slot writer for explicit empty-inventory function component',
            'keep native live zone inventory gap separate'],
        condition_resolved_by_source='zone_init_defaults writes static descriptors/locks/depot fields; no VM or submap allocation precedes count publication',
        native_runtime_reconstruction_claimed=False))
    source=q/'avd-communication-zone/thread-publication.json.gz';old=parent.restore(kernel,source)
    im,code,rows,sizes,published,maximum=binding(kernel)
    bus=Bus(sizes['inner'],published,maximum);bus.memory=old['bus'].memory;before=dict(bus.memory)
    registers=dict(old['registers']);entry=copy.deepcopy(old['paused_zone_frame'])
    assert entry['pc']==B+0x808a34c
    def number(a,n):return int.from_bytes(bytes(bus.memory[a+j]for j in range(n)),'little')
    assert number(parent.THREAD+0x1a8,4)==0
    admissions=[]
    for a,n,role in ((LOCK,8,'SIMPLE_LOCK_DECLARE(all_zones_lock,0)'),
        (COUNT,2,'num_zones static C initializer'),(USED,2,'num_zones_in_use static C initializer'),
        (ARRAY,maximum*STRIDE,'struct zone zone_array[MAX_ZONES], C zero initializer')):
        assert all(a+j not in bus.memory for j in range(n)),(hex(a),'existing runtime state cannot become empty')
        bus.memory.update({a+j:0 for j in range(n)})
        admissions.append(dict(address=a,size=n,bytes='zero',role=role,
            provenance='explicit new EMPTY-INVENTORY COMPONENT input, not observed native runtime'))
    path=out/'01-real-ordered-zone-slot-producer.json.gz'
    if path.exists():
        r=parent.parent.parent.load(path);assert r['incoming_frame']==entry and r['registers_before']==registers
        written=set()
        for e in r['accesses']:
            if e['op']=='write':
                parent.parent.parent.parent.put(bus.memory,e['address'],e['value'],e['width'])
                written.update(range(e['address'],e['address']+e['width']))
            else:
                raw=e['value'].to_bytes(e['width'],'little')
                assert all(a in written or bus.memory.get(a)==v for a,v in zip(range(e['address'],e['address']+e['width']),raw))
        assert all(code.get(t['pc'],b'').hex()==t['bytes']for t in r['trace'])
        registers.clear();registers.update(r['registers'])
    else:
        bus.accesses=[];prior_bank=dict(registers);r=execute(code,entry,bus,registers)
        r.update(incoming_frame=entry,accesses=copy.deepcopy(bus.accesses),registers_before=prior_bank)
        save(path,r)
    assert r['stop']==dict(kind='memory',pc=B+0x808a664,address=PHASE,width=4,first_missing=PHASE),r['stop']
    result=dict(provenance='EXPLICIT_EMPTY_INVENTORY_COMPONENT_FROM_PREEMPTION0_ANCESTOR',
        parent_checkpoint=str(source),frame=r['frame'],stop=r['stop'],registers=registers,
        caller_frame=old['caller_frame'],factory_frame=old['factory_frame'],native_runtime_history=history,
        input_abi=dict(admissions=admissions,inherited=old['input_abi'],
            ancestor='CPU/thread published, preemption0 before current zone acquires its lock',
            component_inventory_empty=True,native_runtime_inventory_produced=False,phase_input_supplied=False,
            public_source_maximum=maximum,target_first_dynamic=FIRST,target_zone_stride=STRIDE),
        memory_delta=parent.parent.parent.delta(before,bus.memory))
    save(out/'checkpoint.json.gz',result)
    save(out/'target-bindings.json',dict(words=rows,
        source='public10063.141.1 zalloc.c:9174-9184,9213-9306,10400-10466; zalloc_internal.h:576',
        target=dict(first_dynamic=FIRST,stride=STRIDE,reserved_count_writer=B+0x808a4dc,
            dynamic_count_writer=B+0x808a634,used_writer=B+0x808a648,unlock=B+0x808a654,
            phase_read=B+0x808a664),
        maximum=dict(value=maximum,kind='compile-time array bound; no runtime maximum producer',
            source='zalloc_internal.h MAX_ZONES; not live allocated/free slot counts'),
        native_history=history))
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_suffix('.c')),
        '-o',str(out/'communication_zone_inventory.so')],check=True)
    lib=C.CDLL(str((out/'communication_zone_inventory.so').resolve()));ptr=C.c_void_p;u64=C.c_uint64
    lib.zone_find_empty.argtypes=[ptr,u64,C.c_uint32,C.POINTER(C.c_uint16),C.POINTER(C.c_uint16),
        C.POINTER(u64),C.POINTER(C.c_uint32),u64];lib.zone_find_empty.restype=u64
    array=C.create_string_buffer(maximum*STRIDE);count=C.c_uint16(0);used=C.c_uint16(0)
    lock=u64(0);preempt=C.c_uint32(0)
    selected=lib.zone_find_empty(array,ARRAY,maximum,C.byref(count),C.byref(used),C.byref(lock),C.byref(preempt),parent.THREAD)
    assert array.raw==bytes(bus.memory[ARRAY+j]for j in range(maximum*STRIDE))
    assert count.value==number(COUNT,2)==39 and used.value==number(USED,2)==1
    assert lock.value==number(LOCK,8)==0 and preempt.value==number(parent.THREAD+0x1a8,4)==0
    assert selected==r['frame']['x'][22]==ARRAY+FIRST*STRIDE
    count_writes=[e for e in r['accesses']if e['op']=='write'and e['address']==COUNT]
    assert [(e['pc'],e['value'])for e in count_writes]==[(B+0x808a4dc,38),(B+0x808a634,39)]
    assert all(bus.memory.get(a)==v for a,v in before.items()),'ancestor RAM or caller live stack changed'
    assert all(PHASE+j not in bus.memory for j in range(4))
    assert all(parent.parent.ZONE+j not in bus.memory for j in range(8))
    restored=restore(kernel,out/'checkpoint.json.gz');assert restored['bus'].memory==bus.memory
    assert restored['frame']==r['frame']and restored['registers']==registers
    checks=dict(status='PASS',new_retired_instructions=r['retired_instructions'],old_cases_reexecuted=0,
        provenance=result['provenance'],native_live_inventory_produced=False,
        public_source_maximum=maximum,reserved_slots_initialized=38,dynamic_slot=38,
        num_zones=39,num_zones_in_use=1,selected=selected,num_zones_writes=count_writes,
        preemption=0,all_zones_lock=0,ordered_lock_lifecycle=True,independent_C_full_array_equal=True,
        old_caller_RAM_and_slotownership_unchanged=True,restore_equal=True,
        zone_self_published=False,IOBuffer_zone_global_published=False,normal_constructor_complete=False,
        phase_supplied=False,stop=r['stop'],native_runtime_history=history)
    save(out/'checks.json',checks);print(json.dumps(checks,indent=2));return checks


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','results-root','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--empty-component-inventory',action='store_true')
    run(**vars(p.parse_args()))
