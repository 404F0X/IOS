"""New selector/restore and real ready-link cases; consume the saved exception state."""
import argparse
import ctypes
from dataclasses import asdict
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from check_handler import Memory
from ane_inspect import macho
from ipc_buffer_validation import read_va
import handler_adapter
from machine import SwitchState


class SwitchMemory(Memory):
    def __init__(self, raw):
        super().__init__(raw)
        self.events = []

    def emit(self, row):
        assert row[0] == 'event' and row[2] == 3, row
        self.events.append(row)
        return True


def load_frame(abi, saved):
    f = abi.Frame()
    f.x[:] = [int(v, 16) for v in saved['frame']['x']]
    f.pc, f.sp, f.nzcv = (int(saved['frame'][n], 16) for n in ('pc', 'sp', 'nzcv'))
    q = bytes.fromhex(saved['frame']['q'])
    expected = ctypes.sizeof(f.q)
    if len(q) != expected:
        raise ValueError(f'checkpoint SIMD state requires {expected} bytes; got {len(q)}')
    ctypes.memmove(ctypes.addressof(f.q), q, len(q))
    return f


def checkpoint_of(frame, arch, bus):
    arch.capture_active_sp(frame)
    result = dict(frame=dict(x=[hex(int(x)) for x in frame.x], pc=hex(frame.pc),
        sp=hex(frame.sp), nzcv=hex(frame.nzcv), q=bytes(frame.q).hex()),
        architecture=asdict(arch), ram=[])
    addresses = sorted(bus.bytes)
    i = 0
    while i < len(addresses):
        start, end = addresses[i], i + 1
        while end < len(addresses) and addresses[end] == addresses[end-1] + 1:
            end += 1
        result['ram'].append(dict(address=hex(start),
            data=bytes(bus.bytes[a] for a in addresses[i:end]).hex()))
        i = end
    return result


def check(payload, source_checkpoint, artifact_root, map_directory, output):
    raw = payload.read_bytes()
    saved = json.loads(source_checkpoint.read_text())
    abi = handler_adapter.load_abi(artifact_root)
    frame = load_frame(abi, saved)
    assert frame.pc == 0x947EC
    frame_address = ctypes.addressof(frame)
    bus = SwitchMemory(raw)
    for region in saved['ram']:
        bus.put(int(region['address'],16), bytes.fromhex(region['data']))
    arch = SwitchState(**saved['architecture'], cntpct_el0=0x123450)
    parsed = macho(raw)
    inputs = []

    def finite(address, data, meaning):
        # Preserve every mapped checkpoint byte; newly required finite inputs
        # must agree on any overlap, not overwrite existing scheduler state.
        for n, value in enumerate(data):
            if address+n in bus.bytes:
                assert bus.bytes[address+n] == value, (hex(address+n),meaning)
        bus.put(address,data)
        inputs.append(dict(address=hex(address), data=data.hex(), meaning=meaning))

    finite(0x50AB08, bytes(0x60),
           'Explicit accounting nesting/active/mode and interrupt-accounting object initial state; trace counters zero.')
    finite(0x50ACB0, bytes(2), 'Explicit tracing enable bytes both zero; actual target feature word B0380 stays 0x3e.')
    finite(0x3100A8, struct.pack('<Q',0x3A0000),
           'Explicit blocked-sender accounting object pointer; real constructor writes this at 9B36C, not reconstructed here.')
    finite(0x3A0000, bytes(0x40), 'Explicit sender accounting object, eight zero Qwords.')
    finite(0xD9D08, read_va(raw,parsed['segments'],0xD9D08,0x60),
           'Timer object boot bytes from target __DATA; runtime offset/sign assumed at their target boot values, not hardware observed.')
    original_context = bytes(bus.bytes[0x360000+n] for n in range(0x328))
    original_sender_stack = bytes(bus.bytes[0x304CE0+n] for n in range(0x420))
    observations = []
    output.mkdir(parents=True,exist_ok=True)

    def get(address,width):
        return int.from_bytes(bytes(bus.bytes[address+n] for n in range(width)),'little')

    def resume(boundary, label):
        stop = handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                   map_directory=map_directory,boundary=boundary)
        observation = dict(label=label, pc=hex(frame.pc), error=int(frame.error),
            lr=hex(frame.x[30]), sp=hex(frame.sp), x0=hex(frame.x[0]), stop=stop)
        observations.append(observation)
        # Save a full restorable state even if a dependency remains unresolved.
        (output/'checkpoint.json').write_text(json.dumps(checkpoint_of(frame,arch,bus),indent=2)+'\n')
        if frame.error or frame.pc != boundary:
            (output/'diagnostic.json').write_text(json.dumps(dict(observations=observations,
                failed_beat=getattr(bus,'failed_beat',None), explicit_inputs=inputs,
                accesses=bus.accesses,events=bus.events),indent=2)+'\n')
        assert frame.error == 0 and frame.pc == boundary, observation

    resume(0x94848,'actual blocked-current/empty-ready branch before CBZ')
    assert get(0x50A5A8,8) == 0 and get(0x50AC2B,1) == 1
    assert frame.x[10] == 0 and frame.x[8] == 0x310000
    resume(0x92C80,'complete selector returned to actual vector caller')
    assert frame.x[0] == 0 and arch.tpidrro_el0 == 0x360000
    assert get(0xD9E28,8) == 0x310000 and get(0x50AC28,1) == 0
    assert get(0x50A5A8,8) == get(0x50A5B0,4) == 0
    assert get(0x50AC34,4) == 0
    assert get(0x50AB18,8) == 0x3A0000 and get(0x50AB20,8) == 1
    # Real accounting calls switch modes 0 -> 2 -> 1 and produce timestamps.
    assert get(0x3A0000,8) == 0x123450
    resume(0x92D60,'actual exception restore completed; ERET is next')
    assert ctypes.addressof(frame) == frame_address
    assert (frame.sp,arch.sp_el0,arch.elr_el1,arch.spsr_el1) == (0xEBA70,0x304CE0,0x9B768,0x80000084)
    assert list(frame.x) == [int.from_bytes(original_context[n*8:n*8+8],'little') for n in range(31)]
    assert bytes(frame.q) == original_context[0x128:0x328]
    assert bytes(bus.bytes[0x304CE0+n] for n in range(0x420)) == original_sender_stack
    assert get(0x31002A,1) == 3 and get(0x342000,8) == 0x310000
    assert get(0x340014,4) == 1 and get(0x340010,4) == 0
    main_checkpoint = checkpoint_of(frame,arch,bus)
    (output/'checkpoint.json').write_text(json.dumps(main_checkpoint,indent=2)+'\n')

    # A separate real producer case: an upstream thread/priority is explicit.
    # It does not supply a worker to the continuous SET2 checkpoint above.
    ready_bus, ready_arch = SwitchMemory(raw), SwitchState(**saved['architecture'])
    ready_frame = abi.Frame()
    worker, priority, head, returned = 0x3B0000, 5, 0x50A608, 0x400000
    ready_bus.put(worker,bytes(0xB0))
    ready_bus.put(head,struct.pack('<QQ',0,head))
    ready_bus.put(0x50A5A8,struct.pack('<Q',0))
    ready_bus.put(0x50A5B0,struct.pack('<I',0))
    ready_frame.pc,ready_frame.sp = 0x9B66C,0x3C0000
    ready_frame.x[0],ready_frame.x[1],ready_frame.x[30] = worker,priority,returned
    ready_stop = handler_adapter.run(ready_bus,ready_arch,ready_frame,
        artifact_root=artifact_root,map_directory=map_directory,boundary=returned)
    assert ready_frame.error == 0 and ready_frame.pc == returned, (ready_stop,hex(ready_frame.pc))
    def rg(a,n):
        return int.from_bytes(bytes(ready_bus.bytes[a+k] for k in range(n)),'little')
    assert rg(head,8) == rg(head+8,8) == worker
    assert rg(worker,8) == 0 and rg(worker+8,8) == head
    assert rg(0x50A5A8,8) == 1<<priority and rg(0x50A5B0,4) == 1
    report = dict(status='PASS',cases=2,source_checkpoint=str(source_checkpoint),
        reused_prior_results=True,reran_set2=False,same_frame_address=True,
        hypothesis='With ready mask zero, real 947ec selector follows the empty-list branch, restores sender context, and does not consume/reply barrier.',
        explicit_inputs=inputs,architecture_input=dict(cntpct_el0='0x123450',
            provenance='Finite constant counter sample; real 94644 computes the timer result from this sample and target timer fields.'),
        observations=observations,selector_return=0,
        state=dict(current_thread='0x310000',current_state=3,ready_mask=0,ready_count=0,
            scheduling_request=0,selection_flag=1,lock=0,active_accounting='0x3a0000',accounting_mode=1,
            queued_write_index=1,queued_read_index=0,reply_owner='0x310000',barrier_replied=False),
        next=dict(pc=hex(frame.pc),word='0xd69f03e0',instruction='ERET',elr=hex(arch.elr_el1),
            target='0x9b768',reason='Architectural exception return is not implemented by this increment.'),
        ready_producer=dict(entry='0x9b66c',end='0x9b6b4',input_thread=hex(worker),input_priority=priority,
            result_mask=1<<priority,result_count=1,head=hex(head),
            provenance='Independent finite thread/priority fixture; actual target stores build links/mask/count. No saved worker context is constructed or attached to the SET2 run.',
            accesses=ready_bus.accesses),accesses=bus.accesses,events=bus.events,
        remaining='Actual manager-worker construction/context and ready publication on the SET2 state; ERET semantics and worker queue consumption/reply remain next boundaries.')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=2,new_pc=hex(frame.pc),barrier_replied=False,
                         worker_producer='9b66c independent finite-input case')))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--source-checkpoint',required=True,type=Path)
    p.add_argument('--artifact-root',required=True,type=Path)
    p.add_argument('--map-directory',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.source_checkpoint,a.artifact_root,a.map_directory,a.output)
