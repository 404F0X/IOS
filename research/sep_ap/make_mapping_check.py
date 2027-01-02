"""New mapping method contexts only; target A64, lifted map, independent C."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import send as s
import interrupt_lock as irq
import pipeline as p
import pipeline_check as oracle
import make_mapping as m
from make_mapping_target import B, MAKE, BASE, LOCK, INITIALIZE, DEFAULT_KERNEL, build
from mapping_target import INIT_FIELDS

DESCRIPTOR, MAP, TASK = 0x620000, 0x630000, 0x650000
CASES = ['missing-descriptor-flags','physical-descriptor-initializer-to-real-global-lock',
         'direct-makeMapping-offset-accumulation','cold-global-lock-real-initializer']


def fixture(case,abi,source):
    state=m.State(source=source)
    state.memory.update((oracle.STACK+n,0xcc) for n in range(oracle.STACK_SIZE))
    state.memory.update((MAP+n,0xcc) for n in range(0x58))
    frame=abi.Frame();frame.x[:]=[0xc100+n for n in range(31)]
    frame.sp,frame.pc,frame.nzcv,frame.x[30]=oracle.SP,MAKE,5,oracle.RETURN
    C.memset(C.addressof(frame.q),0xb5,C.sizeof(frame.q))
    args=[DESCRIPTOR,DESCRIPTOR,TASK,MAP,0x8000001,0,0]
    if case=='cold-global-lock-real-initializer':
        # Separate explicit pre-initializer global lifetime ABI. This RAM is
        # never transplanted into an already stopped mapping context.
        oracle.put(state,LOCK,8,0)
        frame.pc=INITIALIZE;args=[]
    elif case=='physical-descriptor-initializer-to-real-global-lock':
        slot=source['makeMapping_slot'];table=int(slot['address'],16)-0x100
        sign=lambda target,modifier,key:s.qarma.sign_canonical48(target,modifier,
            *p.LAB_KEYS[key],algorithm='qarma5',version='base')
        oracle.put(state,DESCRIPTOR,8,sign(table,s.blend(DESCRIPTOR,0xcda1),'DA'))
        oracle.put(state,int(slot['address'],16),8,
            sign(slot['target'],s.blend(int(slot['address'],16),slot['diversity']),'IA'))
        oracle.put(state,DESCRIPTOR+0x20,4,0x20)
        args=[MAP,DESCRIPTOR,TASK,1,0,0,0x88000]
        frame.pc=INIT_FIELDS
        for reg,value in zip((25,20,19,21,22,23,24),args):frame.x[reg]=value
    else:
        frame.x[:7]=args
        if case=='direct-makeMapping-offset-accumulation':
            oracle.put(state,DESCRIPTOR+0x20,4,0x20)
            oracle.put(state,MAP+0x20,8,0x40)
            oracle.put(state,MAP+0x30,8,0x1000)
            frame.x[5]=args[5]=0x20
    return state,frame,args


def check(artifacts,q,kernel=DEFAULT_KERNEL):
    out=q/'sep-make-mapping';out.mkdir(exist_ok=True)
    source=build(kernel,artifacts,out);abi=s.load_abi(artifacts)
    library=m.build_readable(out/'make_mapping.so')
    code={int(w[0],16):bytes.fromhex(w[1]) for f in source['functions'] for w in f['words']}
    special=('pacibsp','autibsp','retab','autda','blraa','casal')
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
        for f in source['functions'] for w in f['words'] if w[2] in special}
    rows=[]
    for case in CASES:
        dest=out/case;checkpoint=dest/'checkpoint.json.gz'
        if checkpoint.exists():
            with gzip.open(checkpoint,'rt') as stream:saved=json.load(stream)
            assert saved['check_result']['status']=='PASS'
            rows.append(saved['check_result']);continue
        state,frame,args=fixture(case,abi,source);entry=frame.pc;initial=s.snapshot(frame)
        bus=irq.Bus(state);arch=p.Architecture(state,dict(sites),p.LAB_KEYS)
        engine=abi.Native(bus,arch,frame,out/'map/map.so');engine.run(oracle.RETURN)
        assert frame.error==1,(case,s.snapshot(frame),bus.required,arch.required)
        need=bus.required
        raw,raw_frame,_=fixture(case,abi,source)
        count=oracle.original((raw,raw_frame),code,sites,frame,state)
        reference,_,_=fixture(case,abi,source)
        result=m.readable(reference,entry,args,library)
        assert result['status']==0 and result['required']==need,(case,result,need)
        persistent=lambda x:{a:v for a,v in x.memory.items() if not oracle.STACK<=a<oracle.STACK+oracle.STACK_SIZE}
        assert persistent(reference)==persistent(state),'independent C persistent RAM'
        assert oracle.ordered(reference,True)==oracle.ordered(state,True),'independent C ordered bytes'
        if case not in ('missing-descriptor-flags','cold-global-lock-real-initializer'):
            assert frame.pc==B+0x865c570 and need['address']==LOCK
        if case=='cold-global-lock-real-initializer':
            assert frame.pc==B+0x85edf38 and need['address']==B+0xaba20b8
        if case=='physical-descriptor-initializer-to-real-global-lock':
            assert int.from_bytes(bytes(state.memory[MAP+0x28+n] for n in range(8)),'little')==0
        if case=='direct-makeMapping-offset-accumulation':
            assert int.from_bytes(bytes(state.memory[MAP+0x20+n] for n in range(8)),'little')==0x60
        row=dict(status='PASS',name=case,original_instructions=count,
            pc=hex(frame.pc),required=need,full_Frame_RAM_order_equal=True,
            C_persistent_RAM_order_equal=True,native_mapping_complete=False)
        dest.mkdir(exist_ok=True)
        s.save(checkpoint,frame,state,dict(check_result=row,initial_frame=initial,
            required=need,LAB='new explicit descriptor method ABI; runtime vptr/PAC profile explicit, class constructor and VM mapping not produced',
            software_LAB_keys={k:list(map(hex,v)) for k,v in p.LAB_KEYS.items()},
            architecture=state.architecture,arch_events=state.arch_events))
        rows.append(row)
    report=dict(status='PASS',bound_words=source['word_count'],cases=rows,
        descriptor_constructor_complete=False,global_lock_produced=False,
        mapping_VA_produced=False,old_inputs_rerun=False)
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--artifacts',type=Path,required=True);ap.add_argument('--q',type=Path,required=True)
    check(**vars(ap.parse_args()))
