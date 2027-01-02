"""New same-Bus constructor-produced vptr -> sender -> real offline transport."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess

import constructor
import constructor_target
import pipeline as p
import pipeline_check as prior
import interrupt_lock as irq
import send as s
from target import B, ENTRY
from community_codec import PIN
from community_session import OriginalProtocol
from community_session import SoftwareMailbox

OBJECT = prior.OBJECT
MANAGER, ENDPOINT, MESSAGE, FLAGS = 0x310000, 0x320000, 0x330000, 0x340000
CTOR_RETURN, SEND_RETURN = 0x7fff8800, 0x7fff8900


def build(q):
    out = q / 'sep-constructor-pipeline'
    out.mkdir(exist_ok=True)
    directory = out / 'map'
    directory.mkdir(exist_ok=True)
    functions, lifted = [], []
    for name in ('sep-asc-constructor', 'sep-pipeline', 'sep-ap-send'):
        path = q / name / 'map'
        receipt = json.loads((path / 'source-receipt.json').read_text())
        functions += receipt['functions']
        lifted.append((path / 'lifted.inc').read_text())
    addresses = [int(w[0], 16) for fn in functions for w in fn['words']]
    assert len(set(addresses)) == len(addresses), 'component code overlap'
    source = dict(functions=functions, new_words=0,
        scope='new same-Bus invocation order; previously bound component maps',
        source_components=['sep-asc-constructor', 'sep-pipeline', 'sep-ap-send'])
    (directory / 'source-receipt.json').write_text(json.dumps(source, indent=2) + '\n')
    (directory / 'lifted.inc').write_text('\n'.join(lifted))
    for name in ('map.c', 'map.h'):
        (directory / name).write_bytes((q / 'sep-pipeline/map' / name).read_bytes())
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(directory / 'map.so'),
                    str(directory / 'map.c')], check=True)
    (out / 'source.json').write_text(json.dumps(source, indent=2) + '\n')
    return out, source


def fixture(protocol, q, send_source, abi):
    state = p.State(protocol, mapped_base=prior.REGISTERS, q=q, source=send_source,
                    architecture=dict(daif=0x200, tpidr_el1=prior.THREAD))
    # This is the explicit zero-filled raw-storage constructor ABI prescribed
    # by the real typed operator-new flags. Allocation has not returned here.
    state.memory.update((OBJECT + n, 0) for n in range(0x1a8))
    state.memory.update((prior.STACK + n, 0xcc) for n in range(prior.STACK_SIZE))
    for a, width, value in ((MANAGER + 0x88, 8, OBJECT), (MANAGER + 0xcc, 4, 2),
            (MANAGER + 0x12c, 1, 0), (MANAGER + 0x120, 8, 0), (MANAGER + 0x108, 8, 0),
            (ENDPOINT, 4, 5), (MESSAGE, 8, prior.MESSAGE), (FLAGS, 4, 0),
            (send_source['debug_GOT']['fixup']['target'], 4, 0)):
        prior.put(state, a, width, value)
    transport_source = json.loads((q / 'sep-ap-send/transport-21G93/source.json').read_text())
    binding = next(row for row in transport_source['class_bindings'] if row['name'] == 'AppleASCWrapV6SEP')
    slot = binding['postMailbox']
    address = int(slot['address'], 16)
    assert slot['target'] == p.POST and slot['diversity'] == 0x11c7
    signed = s.qarma.sign_canonical48(slot['target'], s.blend(address, slot['diversity']),
                                   *p.LAB_KEYS['IA'], algorithm='qarma5', version='base')
    prior.put(state, address, 8, signed)
    frame = abi.Frame()
    frame.x[:] = [0xabcd000000000000 + n for n in range(31)]
    frame.x[0], frame.x[30] = OBJECT, CTOR_RETURN
    frame.sp, frame.pc, frame.nzcv = prior.SP, constructor_target.CTOR, 9
    C.memset(C.addressof(frame.q), 0xbc, C.sizeof(frame.q))
    return state, frame


def sender_entry(frame):
    frame.pc, frame.sp, frame.error, frame.detail = ENTRY, prior.SP, 0, 0
    frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[4] = MANAGER, ENDPOINT, MESSAGE, 0, FLAGS
    frame.x[30] = SEND_RETURN


def encode_state(state):
    return dict(memory=s.blocks(state.memory), trace=state.trace,
        architecture=state.architecture, arch_events=state.arch_events, peer=state.peer.snapshot())


def decode_state(saved, protocol, q, send_source):
    state = p.State(protocol, mapped_base=prior.REGISTERS, q=q, source=send_source,
                    architecture=saved['architecture'])
    for block in saved['memory']:
        address = int(block['address'], 16)
        state.memory.update((address+n, byte) for n, byte in enumerate(bytes.fromhex(block['data_hex'])))
    state.trace, state.arch_events = saved['trace'], saved['arch_events']
    state.peer = SoftwareMailbox.restore(protocol, saved['peer'])
    return state


def decode_frame(saved, abi):
    frame = abi.Frame()
    frame.x[:] = [int(value, 16) for value in saved['x']]
    for name in ('sp', 'pc', 'nzcv', 'detail'):
        setattr(frame, name, int(saved[name], 16))
    frame.error = saved['error']
    C.memmove(C.addressof(frame.q), bytes.fromhex(saved['q']), C.sizeof(frame.q))
    return frame


def check(artifacts, q):
    out = q / 'sep-constructor-pipeline'
    assert not (out / 'checks.json').exists(), 'new constructor integration already retained'
    out, source = build(q)
    abi = s.load_abi(artifacts)
    protocol = OriginalProtocol(artifacts / ('sources/m1n1-' + PIN))
    send_source = json.loads((q / 'sep-ap-send/source.json').read_text())
    code = {int(w[0], 16): bytes.fromhex(w[1]) for f in source['functions'] for w in f['words']}
    special = ('pacibsp', 'autibsp', 'retab', 'pacda', 'autda', 'xpacd', 'blraa', 'braa', 'mrs', 'msr', 'wfe', 'casa')
    sites = {int(w[0], 16): (int.from_bytes(bytes.fromhex(w[1]), 'little'), w[2])
             for f in source['functions'] for w in f['words'] if w[2] in special}
    persistent = lambda x: {a: v for a, v in x.memory.items() if not prior.STACK <= a < prior.STACK + prior.STACK_SIZE}
    constructed = out / 'constructed.json.gz'
    if constructed.exists():
        with gzip.open(constructed, 'rt') as stream:
            saved = json.load(stream)
        assert saved['constructor_phase_passed'] is True
        state, raw_state, reference = (decode_state(saved[name], protocol, q, send_source)
                                      for name in ('native', 'raw', 'readable'))
        frame, raw_frame = (decode_frame(saved[name], abi) for name in ('frame', 'raw_frame'))
        first_count = saved['original_instructions']
    else:
        state, frame = fixture(protocol, q, send_source, abi)
        first_bus = irq.Bus(state)
        first_architecture = p.Architecture(state, sites, p.LAB_KEYS)
        first_engine = abi.Native(first_bus, first_architecture, frame, out / 'map/map.so')
        first_engine.run(CTOR_RETURN)
        assert frame.pc == CTOR_RETURN and not frame.error
        first_count, raw_state, raw_frame = prior.original(fixture(protocol, q, send_source, abi),
            code, sites, frame, state, return_context=True)
        reference, _ = fixture(protocol, q, send_source, abi)
        result = constructor.readable(reference, sites, constructor_target.CTOR, OBJECT,
            q / 'sep-asc-constructor/constructor.so', keys=p.LAB_KEYS)
        assert result['status'] == 1 and result['required'] is None
        assert persistent(reference) == persistent(state)
        assert prior.ordered(reference, True) == prior.ordered(state, True)
        with gzip.open(constructed, 'wt') as stream:
            json.dump(dict(constructor_phase_passed=True, original_instructions=first_count,
                frame=s.snapshot(frame), raw_frame=s.snapshot(raw_frame),
                native=encode_state(state), raw=encode_state(raw_state), readable=encode_state(reference)), stream)
    bus = irq.Bus(state)
    architecture = p.Architecture(state, sites, p.LAB_KEYS)
    engine = abi.Native(bus, architecture, frame, out / 'map/map.so')
    vptr = int.from_bytes(bytes(state.memory[OBJECT + n] for n in range(8)), 'little')
    decoded, ok = s.authenticate48(vptr, s.blend(OBJECT, 0xcda1), *p.LAB_KEYS['DA'], algorithm='qarma5', version='base')
    assert ok and decoded == B + 0x7b1b4b8
    constructor_writes = [row for row in state.trace if row['op'] == 'store' and row['address'] == OBJECT]
    assert len(constructor_writes) == 6
    # State2 admits the reserved control endpoint. This is a new caller
    # parameter at the separate sender method entry, not object startup data.
    for caller_state in (state, raw_state, reference):
        prior.put(caller_state, ENDPOINT, 4, 0xfe)
    sender_entry(frame)
    sender_entry(raw_frame)
    engine.run(SEND_RETURN)
    assert frame.error == 2 and frame.pc == B + 0x951ae44, dict(pc=hex(frame.pc), error=frame.error,
        required=bus.required, architecture=architecture.required, x0=hex(frame.x[0]))
    need = dict(kind='service', pc=frame.x[30] - 4, target=frame.pc,
                args=list(frame.x[:1]), role='unimplemented real transport callee')
    second_count = prior.original((raw_state, raw_frame), code, sites, frame, state)
    c_result = s.readable(reference, MANAGER, ENDPOINT, MESSAGE, FLAGS, prior.SP,
                         library=q / 'sep-ap-send/send.so')
    assert c_result['required'] == need
    assert persistent(reference) == persistent(state)
    assert prior.ordered(reference, True) == prior.ordered(state, True)
    assert state.peer.inbox == [] and state.peer.trace == []
    assert frame.x[21] == 0xe00002d7
    authentication = [row for row in state.trace if row['op'] == 'authentication_input']
    assert any(row['pc'] == B + 0x951a39c and row['result'] == p.POST for row in authentication)
    for row in (state, reference):
        packet = [r for r in row.trace if r['op'] == 'store' and r['pc'] == B + 0x951a360]
        assert [r['value'] for r in packet] == [(prior.MESSAGE & ~255) | 0xfe, 0]
    s.save(out / 'checkpoint.json.gz', frame, state, dict(required=need,
        LAB='single zero-filled raw-storage constructor ABI plus explicit sender ABI; allocator/start not completed',
        software_LAB_keys={k: list(map(hex, v)) for k, v in p.LAB_KEYS.items()},
        architecture=state.architecture, arch_events=state.arch_events, peer=state.peer.snapshot(),
        allocator_completed=False, provider_started=False, vptr_prefilled=False,
        sender_call_inputs=dict(endpoint=0xfe, stage='separate sender method entry')))
    report = dict(status='PASS', constructor_original_instructions=first_count,
        sender_original_instructions=second_count, vptr_producer_stores=6,
        full_Frame_RAM_architecture_order_equal=True, C_persistent_RAM_order_equal=True,
        actual_transport_result='0xe00002d7 offline', required=need,
        allocator_completed=False, provider_started=False, vptr_prefilled=False,
        old_cases_rerun=False, hardware_operations=0)
    (out / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--q', type=Path, required=True)
    check(**vars(parser.parse_args()))
