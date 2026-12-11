"""Real IOService resource consumers over the completed fresh registry.

Only this new consumer path runs. All constructor/property production is restored
from the prior checkpoint. Native driver service publication and VM stay absent.
"""
from __future__ import annotations
import argparse, copy, ctypes as C, json, subprocess
from pathlib import Path
from accessor import blend
from community_provider import Image, B
from community_packet import IA
from community_irq_copy import sign
from registry_object import (State, raw_target, put, frame_at, number_at,
    RECEIVER, DICT, DATA, ARRAY, SYMBOL, LOCK, THREAD, SVT)

RETURN = 0x7FFF9C00
SUB = 0x5B0000


def write(path, value):
    path.write_text(json.dumps(value, indent=2)+'\n')


def run(args):
    out=args.output; out.mkdir(parents=True,exist_ok=True)
    assert (out/'experiment.json').exists(), 'write the hypothesis before running'
    saved=json.loads(args.previous.read_text()); base=saved['frame']
    assert saved['provenance']=='FRESH_CONSTRUCTED_REGISTRY_WITH_ACTUAL_PROPERTY_WRITE_READ_REPLACEMENT'
    bindings=json.loads((args.results_root/'avd-device-memory-segments/target-bindings.json').read_text())
    state=State({r['address']:r['value'] for r in saved['memory']},bytes.fromhex(bindings['jump_table']))
    code={r['pc']:bytes.fromhex(r['bytes']) for r in bindings['code']}
    for directory in ['avd-subrange-memory','avd-device-memory-publish','avd-resource-registry','avd-registry-object']:
        source=json.loads((args.results_root/directory/'target-bindings.json').read_text())
        code.update({r['pc']:bytes.fromhex(r['bytes']) for r in source['new_words']})
    im=Image(args.kernel); rows=[]; fixups=[]
    for lo,hi in [(0x8601284,0x86013EC),(0x85814D4,0x8581504),
                  (0x865E39C,0x865E410),(0x89646D4,0x8964748)]:
        for row in im.window(lo,hi):
            code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    for vt,off in [(SVT,0x3C8),(SVT,0x3D0),(B+0x7A90C18,0x118),(B+0x7A9B080,0xE8)]:
        f=im.fixup(vt+off)
        assert (f['auth'],f['key'],f['addrdiv'])==(1,0,1)
        put(state,f['field'],sign(f['target'],blend(f['field'],f['diversity']),IA),8)
        fixups.append(f)
    assert all(B+0x7AD2790+j not in state.memory for j in range(8))
    # Page admission only: strict State.load still rejects absent kernel_task.
    code[B+0x7AD2000]=code.get(B+0x7AD2000,b'')
    abi=dict(provenance='FRESH_CONSTRUCTED_REGISTRY_CONSUMER',
        source_checkpoint=str(args.previous),receiver=RECEIVER,
        receiver_type='actual IOService constructor, completed IORegistryEntry base init',
        native_AppleARMIODevice_receiver='absent',array=ARRAY,descriptor=SUB,
        inherited_abi='all fresh allocation, symbol pool and software lock/thread ABIs from source checkpoint',
        new_service='TPIDR_EL1 returns the existing software thread 0x690000',
        native_kernel_task='absent; no return map VA service')
    write(out/'abi.json',abi)
    write(out/'target-bindings.json',dict(new_words=rows,fixups=fixups,
        public_sources=['IOService.cpp:8287..8318','OSArray.cpp:394..401','IOMemoryDescriptor.cpp:5720..5727']))
    cases=[]; services=[]
    def call(name,frame,boundary=RETURN):
        checkpoint=out/(name+'.json')
        if checkpoint.exists():
            r=json.loads(checkpoint.read_text())
            if (r['incoming_frame']==frame and r['component_abi']==abi and
                r['stop']['kind']!='unicorn_error' and
                not(r['stop']['kind']=='unbound_code' and r['stop']['pc'] in code) and
                all(code.get(t['pc'],b'').hex()==t['bytes'] for t in r['trace'])):
                for event in r['accesses']:
                    if event['op']=='store':put(state,event['address'],event['value'],event['width'])
                cases.append(dict(name=name,retired_instructions=r['retired_instructions'],stop=r['stop']))
                return r
        state.trace=[]; r=raw_target(code,frame,state,boundary=boundary)
        r.update(incoming_frame=frame,component_abi=abi,
            memory=[dict(address=a,value=v) for a,v in sorted(state.memory.items())])
        write(checkpoint,r)
        cases.append(dict(name=name,retired_instructions=r['retired_instructions'],stop=r['stop']))
        return r
    def fresh(pc,registers):
        f=frame_at(base,B+pc,registers,sp=0x768E00);f['x'][30]=RETURN;return f
    def resume(name,frame):
        for i in range(8):
            r=call(name+'-'+str(i),frame)
            if r['stop']['kind']=='system_register' and 'tpidr_el1' in r['stop']['operand']:
                pc=r['stop']['pc'];reg=int(r['stop']['operand'].split(',')[0][1:])
                frame=copy.deepcopy(r['frame']);frame['pc']=pc+4;frame['x'][reg]=THREAD
                services.append(dict(path=name,pc=pc,kind='inherited_software_thread',value=THREAD))
            else:return r
        raise RuntimeError('unexpected service loop')
    returned={}
    for index in [0,1,0xFFFFFFFF]:
        r=resume('get-device-memory-'+str(index),fresh(0x860130C,{0:RECEIVER,1:index}))
        assert r['stop']==dict(kind='returned',pc=RETURN),r['stop']
        returned[index]=r['frame']['x'][0]
        assert returned[index]==(SUB if index==0 else 0)
    # Real mapDeviceMemoryWithIndex returns NULL before touching VM for OOB.
    absent=resume('map-device-memory-oob',fresh(0x8601284,{0:RECEIVER,1:1,2:0}))
    assert absent['stop']==dict(kind='returned',pc=RETURN) and absent['frame']['x'][0]==0
    # Original AVD call argument/dispatch block starts after native driver+128
    # load. X0 is the actually constructed carrier, an explicit component ABI.
    # The absent native driver is never allocated or populated in this branch.
    avd=resume('avd-real-resource-call',fresh(0x89646D8,{0:RECEIVER}))
    assert avd['stop']==dict(kind='memory',pc=B+0x865E3B8,address=B+0x7AD2790,
        width=8,first_missing=B+0x7AD2790),avd['stop']
    assert avd['frame']['x'][0]==SUB and avd['frame']['x'][1]==0
    write(out/'avd-resource-to-map-native-stop.json',dict(
        frame=avd['frame'],memory=avd['memory'],stop=avd['stop'],component_abi=abi,
        consumer_entry=B+0x89646D8,native_service_load=B+0x89646D4,
        native_service_origin='AVD driver+0x128 publisher not present',
        source_checkpoint=str(args.previous),
        next_consumer='AVD stores real map at 0x896470c, then getter 0x8964740; provider+0x10 awaits its VA'))
    # The lookup borrows the descriptor: no retain/release or collection change.
    assert number_at(state,DICT+0x14,4)==1 and number_at(state,DICT+0xC,4)==2
    assert number_at(state,ARRAY+8,4)==0x10001 and number_at(state,SUB+8,4)==0x10001
    assert number_at(state,LOCK+8,8)==0 and number_at(state,LOCK+0x18,8)==0 and number_at(state,LOCK+0x20,4)==0
    so=out/'registry_memory_consumer.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(so.resolve())); model=lib.registry_memory_get
    model.restype=C.c_uint64; model.argtypes=[C.c_uint64]*4+[C.c_uint32,C.POINTER(C.c_uint64),C.c_uint32]
    lib.registry_memory_calls_map.argtypes=[C.c_uint64];lib.registry_memory_calls_map.restype=C.c_int
    items=(C.c_uint64*1)(number_at(state,0x5E0000,8))
    for index,value in returned.items():
        expected=model(number_at(state,DATA,8),SYMBOL,number_at(state,DATA+8,8),ARRAY,
            number_at(state,ARRAY+0x14,4),items,index)
        assert value==expected
        assert lib.registry_memory_calls_map(value)==(index==0)
    write(out/'services.json',services)
    result=dict(status='PASS_REAL_RESOURCE_LOOKUP_AND_MAP_ENTRY',
        new_retired_instructions=sum(c['retired_instructions'] for c in cases),
        get_device_memory_returns={str(k):v for k,v in returned.items()},map_oob_return=0,
        avd_call=dict(entry=B+0x89646D8,receiver=RECEIVER,index=0,options=0,
            returned_descriptor=SUB,descriptor_map_entry=B+0x865E39C,stop=avd['stop']),
        source_physical_range=dict(address=0x3A0004000,length=0x1400000,
            origin='previous completed IOSubMemoryDescriptor; physical, no map VA'),
        collection_unchanged=True,lock_released=True,C_source_model_pass=True,
        old_cases_reexecuted=0,components=cases)
    write(out/'results.json',result);print(json.dumps(result,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--results-root',type=Path,default=Path('../..'))
    p.add_argument('--previous',type=Path,default=Path('../../avd-registry-object/completed-registry-component.json'))
    p.add_argument('--output',type=Path,default=Path('../../avd-registry-memory-consumer'))
    run(p.parse_args())
