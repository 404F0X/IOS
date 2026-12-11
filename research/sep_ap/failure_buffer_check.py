"""New source-backed descriptor paths; preserve the earlier five pass states."""
import argparse
import json
from pathlib import Path
import failure as f
import failure_check as first
import pipeline as p
import pipeline_check as prior
import interrupt_lock as irq
import send as s
from failure_target import B, BUFFER, DEFAULT_KERNEL, build
from community_codec import PIN
from community_session import OriginalProtocol

DATA, RANGES, STATUS = 0x380000, 0x390000, 0x380020


def fixture(case, protocol, artifacts, q, source):
    saved,state,abi,frame = first.fixture('descriptor-vptr-input',protocol,artifacts,q,source)
    state.failure_library = q/'sep-panic-buffer-memory/failure.so'
    binding=source['buffer_method']
    table=int(binding['vtable'],16)
    def signed(pointer,modifier,key):
        return s.qarma.sign_canonical48(pointer,modifier,*p.LAB_KEYS[key],algorithm='qarma5',version='base')
    prior.put(state,first.DESCRIPTOR,8,signed(table,s.blend(first.DESCRIPTOR,0xcda1),'DA'))
    slot=int(binding['slot'],16)
    prior.put(state,slot,8,signed(BUFFER,s.blend(slot,0xf4f4),'IA'))
    if case=='physical-buffer-clear-state':
        prior.put(state,first.DESCRIPTOR+0x20,4,0x20)
        prior.put(state,first.DESCRIPTOR+0xb8,8,DATA)
    else:
        prior.put(state,first.DESCRIPTOR+0x20,4,0x30)
        prior.put(state,first.DESCRIPTOR+0x60,8,RANGES)
        prior.put(state,RANGES,8,DATA)
    prior.put(state,first.REGION+0x20,8,STATUS)
    prior.put(state,STATUS,1,31 if case=='physical-buffer-clear-state' else 32)
    prior.put(state,first.CHANNEL+0x30,4,2 if case=='virtual-buffer-sync-slot' else 0)
    if case=='virtual-buffer-sync-slot':
        prior.put(state,first.CHANNEL+0x38,8,0x80)
        prior.put(state,DATA+0x90+8,8,0x100)
        prior.put(state,DATA+0x90+4,4,4)
    return saved,state,abi,frame


def check(artifacts,q,kernel=DEFAULT_KERNEL):
    out=q/'sep-panic-buffer-memory'
    assert not (out/'checks.json').exists(),'new memory paths already retained'
    out,source=build(kernel,artifacts,q,out_name=out.name,
        windows=[('IOBufferMemoryDescriptor_getBytesNoCopy',BUFFER,B+0x865193c)],
        retained_path='sep-panic-buffer')
    protocol=OriginalProtocol(artifacts/('sources/m1n1-'+PIN))
    code={int(w[0],16):bytes.fromhex(w[1]) for fn in source['functions'] for w in fn['words']}
    special=('pacibsp','autibsp','retab','pacda','autda','xpacd','blraa','braa','mrs','msr','wfe','casa')
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
        for fn in source['functions'] for w in fn['words'] if w[2] in special}
    rows=[]
    for case in ('physical-buffer-clear-state','virtual-buffer-panic-state','virtual-buffer-sync-slot'):
        destination=out/case
        destination.mkdir(exist_ok=True)
        if (destination/'result.json').exists():
            rows.append(json.loads((destination/'result.json').read_text()));continue
        saved,state,abi,frame=fixture(case,protocol,artifacts,q,source)
        entry,object_address=frame.pc,frame.x[0]
        bus=irq.Bus(state);architecture=p.Architecture(state,dict(sites),p.LAB_KEYS)
        abi.Native(bus,architecture,frame,out/'map/map.so').run(first.SEND_RETURN)
        if frame.error==1:need=bus.required
        elif frame.error==2:
            assert case=='virtual-buffer-panic-state' and frame.pc==B+0x9536014
            need=dict(kind='service',pc=frame.x[30]-4,target=frame.pc,
                args=list(frame.x[:2]),role='unimplemented real transport callee')
        else:
            assert not frame.error and case=='physical-buffer-clear-state' and frame.pc==first.SEND_RETURN
            need=None
        _,raw,_,raw_frame=fixture(case,protocol,artifacts,q,source)
        count=prior.original((raw,raw_frame),code,sites,frame,state)
        _,reference,_,_=fixture(case,protocol,artifacts,q,source)
        result=f.readable(reference,entry,object_address)
        assert result['required']==need,(case,result,need)
        persistent=lambda st:{a:v for a,v in st.memory.items() if not prior.STACK<=a<prior.STACK+prior.STACK_SIZE}
        assert persistent(reference)==persistent(state)
        assert prior.ordered(reference,True)==prior.ordered(state,True)
        if need is None:assert frame.x[0]==result['x0']==0 and result['status']==1
        if case=='virtual-buffer-sync-slot':
            assert need['address']==first.CHANNEL and frame.pc==B+0x9523044
        s.save(destination/'checkpoint.json.gz',frame,state,dict(required=need,LAB=saved['LAB'],
            software_LAB_keys=saved['software_LAB_keys'],architecture=state.architecture,
            arch_events=state.arch_events,peer=state.peer.snapshot(),source='../source.json',
            input_scope='new finite IOBufferMemoryDescriptor/channel method ABI',
            native_panic_buffer_produced=False))
        row=dict(name=case,status='PASS',new_original_instructions=count,pc=hex(frame.pc),required=need,
            full_Frame_RAM_order_equal=True,C_persistent_RAM_order_equal=True,
            native_panic_buffer_produced=False)
        (destination/'result.json').write_text(json.dumps(row,indent=2)+'\n');rows.append(row)
    report=dict(status='PASS',paths=rows,new_words=source['new_words'],
        new_original_instructions=sum(row['new_original_instructions'] for row in rows),
        old_cases_rerun=False,native_panic_buffer_produced=False,hardware_operations=0)
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts',type=Path,required=True)
    parser.add_argument('--q',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL)
    check(**vars(parser.parse_args()))
