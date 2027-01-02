"""Only new lock-group production contexts; no old mapping test invocation."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import send as s
import interrupt_lock as irq
import pipeline as p
import pipeline_check as oracle
from make_mapping import State
import lock_group as m
from lock_group_target import B, INIT, GROUP_INIT, GUARD, VIEW, DEFAULT_KERNEL, build

RAW_GROUP=0x660000
CASES=('IOLibInit-real-lock-group-allocator','explicit-group-init-refcount-prefix')


def fixture(case,abi,source):
    state=State(source=source)
    state.memory.update((oracle.STACK+n,0xcc) for n in range(oracle.STACK_SIZE))
    frame=abi.Frame();frame.x[:]=[0xc200+n for n in range(31)]
    frame.sp,frame.pc,frame.nzcv,frame.x[30]=oracle.SP,INIT,5,oracle.RETURN
    C.memset(C.addressof(frame.q),0xb6,C.sizeof(frame.q));args=[]
    if case==CASES[0]:oracle.put(state,GUARD,1,0)
    else:
        state.memory.update((RAW_GROUP+n,0xcc) for n in range(0x58))
        args=[RAW_GROUP,B+0x70a3687,0x80000000]
        frame.pc=GROUP_INIT;frame.x[:3]=args
    return state,frame,args


def check(artifacts,q,kernel=DEFAULT_KERNEL):
    out=q/'sep-lock-group';out.mkdir(exist_ok=True)
    source=build(kernel,artifacts,out);abi=s.load_abi(artifacts)
    library=m.build_readable(out/'lock_group.so')
    code={int(w[0],16):bytes.fromhex(w[1]) for f in source['functions'] for w in f['words']}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
        for f in source['functions'] for w in f['words'] if w[2] in ('pacibsp','autibsp','retab','mrs')}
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
        if case==CASES[0]:
            assert frame.error==1 and frame.pc==B+0x802760c
            need=bus.required;assert need['address']==VIEW
        else:
            assert frame.error==2 and frame.pc==B+0x7fc68c0
            need=dict(kind='service',pc=B+0x8125ff0,target=frame.pc,args=[B+0x70a3687])
        raw,raw_frame,_=fixture(case,abi,source)
        count=oracle.original((raw,raw_frame),code,sites,frame,state)
        reference,_,_=fixture(case,abi,source)
        result=m.readable(reference,entry,args,library)
        assert result['status']==0 and result['required']==need,(case,result,need)
        persistent=lambda x:{a:v for a,v in x.memory.items() if not oracle.STACK<=a<oracle.STACK+oracle.STACK_SIZE}
        assert persistent(reference)==persistent(state),'C persistent RAM'
        assert oracle.ordered(reference,True)==oracle.ordered(state,True),'C ordered bytes'
        if case==CASES[1]:
            assert bytes(state.memory[RAW_GROUP+n] for n in range(0x58))==b'\1'+b'\0'*0x57
        row=dict(status='PASS',name=case,original_instructions=count,pc=hex(frame.pc),
            required=need,full_Frame_RAM_order_equal=True,C_persistent_RAM_order_equal=True,
            lock_group_published=False)
        dest.mkdir(exist_ok=True)
        s.save(checkpoint,frame,state,dict(check_result=row,initial_frame=initial,
            required=need,LAB='independent lock-group pre-initializer or raw-group method ABI; allocation has not returned',
            software_LAB_keys={k:list(map(hex,v)) for k,v in p.LAB_KEYS.items()},
            architecture=state.architecture,arch_events=state.arch_events))
        rows.append(row)
    report=dict(status='PASS',new_bound_words=source['word_count'],cases=rows,
        lock_group_published=False,lock_group_allocator_returned=False,old_mapping_inputs_rerun=False)
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--artifacts',type=Path,required=True);ap.add_argument('--q',type=Path,required=True)
    check(**vars(ap.parse_args()))
