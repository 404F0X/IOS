"""Continue the retained sender; check new panic-buffer lifecycle boundaries."""
import argparse
import ctypes as C
import json
from pathlib import Path

import failure as f
import pipeline as p
import pipeline_check as prior
import interrupt_lock as irq
import send as s
from constructor_pipeline_check import MANAGER, SEND_RETURN
from community_codec import PIN
from community_session import OriginalProtocol
from failure_target import B, FAILURE, CREATE, DEFAULT_KERNEL, build

REGION, CHANNEL, DESCRIPTOR = 0x350000, 0x360000, 0x370000


def restore(protocol, artifacts, q):
    source = json.loads((q/'sep-ap-send/source.json').read_text())
    saved, state, abi, frame = p.restore(q/'sep-constructor-pipeline/checkpoint.json.gz',
        protocol=protocol, source=source, artifacts=artifacts, q=q)
    state.__class__ = f.State
    assert frame.pc == FAILURE and frame.error == 2
    frame.error = frame.detail = 0
    return saved, state, abi, frame


def fixture(case, protocol, artifacts, q, source):
    saved, state, abi, frame = restore(protocol, artifacts, q)
    if case == 'retained-sender':
        return saved, state, abi, frame
    frame.pc, frame.sp, frame.x[0], frame.x[30] = FAILURE, prior.SP, MANAGER, SEND_RETURN
    if case == 'explicit-null-panic-buffer':
        prior.put(state, MANAGER+0xf8, 8, 0)
    elif case in ('channel-backing-input', 'descriptor-vptr-input'):
        prior.put(state, MANAGER+0xf8, 8, REGION)
        prior.put(state, REGION+0x10, 8, CHANNEL)
        prior.put(state, REGION+0x1c, 4, 1)
        if case == 'descriptor-vptr-input':
            prior.put(state, CHANNEL+0x10, 8, DESCRIPTOR)
        # Immutable image GOT/vtable relocations, signed for this recipient's
        # explicit software IA profile. No live object bytes are inferred.
        for address, row in source['image_fixups'].items():
            a, value = int(address, 16), row['target']
            if row['auth']:
                assert row['key'] == 0 and row['addrdiv'] == 1
                value = s.qarma.sign_canonical48(value, s.blend(a, row['diversity']),
                    *p.LAB_KEYS['IA'], algorithm='qarma5', version='base')
            prior.put(state, a, 8, value)
    elif case == 'panic-buffer-allocation':
        frame.pc, frame.x[0] = CREATE, CHANNEL
    else:
        raise ValueError(case)
    return saved, state, abi, frame


def check(artifacts, q, kernel=DEFAULT_KERNEL):
    out = q/'sep-panic-buffer'
    assert not (out/'checks.json').exists(), 'new panic-buffer checks already retained'
    out, source = build(kernel, artifacts, q)
    protocol = OriginalProtocol(artifacts/('sources/m1n1-'+PIN))
    code = {int(w[0],16): bytes.fromhex(w[1]) for fn in source['functions'] for w in fn['words']}
    special = ('pacibsp','autibsp','retab','pacda','autda','xpacd','blraa','braa','mrs','msr','wfe','casa')
    sites = {int(w[0],16): (int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
        for fn in source['functions'] for w in fn['words'] if w[2] in special}
    rows = []
    for case in ('retained-sender', 'explicit-null-panic-buffer',
                 'channel-backing-input', 'descriptor-vptr-input', 'panic-buffer-allocation'):
        destination = out/case
        destination.mkdir(exist_ok=True)
        if (destination/'result.json').exists():
            rows.append(json.loads((destination/'result.json').read_text()))
            continue
        saved,state,abi,frame = fixture(case,protocol,artifacts,q,source)
        entry, object_address = frame.pc, frame.x[0]
        bus = irq.Bus(state)
        architecture = p.Architecture(state,dict(sites),p.LAB_KEYS)
        engine = abi.Native(bus,architecture,frame,out/'map/map.so')
        engine.run(SEND_RETURN)
        if not frame.error:
            assert case == 'explicit-null-panic-buffer' and frame.pc == SEND_RETURN
            need = None
        elif frame.error == 1:
            need = bus.required
        elif frame.error == 2:
            assert case == 'panic-buffer-allocation' and frame.pc == B+0x8581240
            need = dict(kind='service',pc=frame.x[30]-4,target=frame.pc,
                args=list(frame.x[:2]),role='unimplemented real transport callee')
        else:
            raise AssertionError(s.snapshot(frame))
        _,raw,_,raw_frame = fixture(case,protocol,artifacts,q,source)
        count = prior.original((raw,raw_frame),code,sites,frame,state)
        _,reference,_,_ = fixture(case,protocol,artifacts,q,source)
        result = f.readable(reference,entry,object_address)
        assert result['required'] == need,(case,result,need)
        persistent=lambda st: {a:v for a,v in st.memory.items() if not prior.STACK<=a<prior.STACK+prior.STACK_SIZE}
        assert persistent(reference)==persistent(state),case
        assert prior.ordered(reference,True)==prior.ordered(state,True),case
        assert reference.architecture==state.architecture
        assert reference.peer.snapshot()==state.peer.snapshot()
        if need is None:
            assert frame.x[0]==result['x0']==0 and result['status']==1
        if case=='retained-sender':
            assert need['address']==MANAGER+0xf8 and frame.pc==B+0x951ae5c
        elif case=='channel-backing-input':
            assert need['address']==CHANNEL+0x10 and frame.pc==B+0xa1449d4
        elif case=='descriptor-vptr-input':
            assert need['address']==DESCRIPTOR and frame.pc==B+0x9522ff4
        s.save(destination/'checkpoint.json.gz',frame,state,dict(required=need,
            LAB=saved['LAB'], software_LAB_keys=saved['software_LAB_keys'],
            architecture=state.architecture,arch_events=state.arch_events,peer=state.peer.snapshot(),
            native_panic_buffer_produced=False,source='../source.json',
            input_scope='own retained sender' if case=='retained-sender' else 'separate finite method ABI'))
        row=dict(name=case,status='PASS',new_original_instructions=count,pc=hex(frame.pc),required=need,
            full_Frame_RAM_architecture_order_equal=True,C_persistent_RAM_order_equal=True,
            native_panic_buffer_produced=False)
        (destination/'result.json').write_text(json.dumps(row,indent=2)+'\n')
        rows.append(row)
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
