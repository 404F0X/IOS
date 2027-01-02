"""One new case: actual target state writer -> accepted SendBufMsg runtime."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
import handler_adapter
from check_handler import Memory, NoArchitecture
import adapter


def check(payload, artifact_root, producer_directory, handler_directory, output):
    abi = handler_adapter.load_abi(artifact_root)
    bus = Memory(payload.read_bytes())
    manager, command, stack = 0x200000, 0x210000, 0x300000
    endpoint, new_state = 2, 2
    record = manager + endpoint * 0x1130
    state_address = record + 0x2C0
    transition_count = record + new_state * 4 + 0x135C
    send_count = record + new_state * 0x2C + 0x1384
    bus.put(manager, bytes([0xAA]) * 0x5000)
    bus.put(stack, bytes(0x5000))
    bus.put(0xD9CB0, struct.pack('<Q', 0x4F5A7B6C89102132))
    bus.put(manager + 8, struct.pack('<I', 0))
    bus.put(transition_count, struct.pack('<I', 7))
    bus.put(send_count, struct.pack('<I', 9))
    bus.put(manager + endpoint * 8 + 0x280, struct.pack('<Q', 0))
    bus.put(manager + endpoint * 8 + 0x2A0, struct.pack('<Q', 0))
    bus.put(command + 0x10, struct.pack('<I', endpoint))
    bus.put(command + 0x18, struct.pack('<I', 0))
    frame = abi.Frame()
    frame.x[:] = [0x100 + n for n in range(31)]
    frame.x[0], frame.x[1], frame.x[2] = manager, endpoint, new_state
    frame.x[30], frame.sp, frame.pc = 0x400100, stack + 0x5000, adapter.ENTRY
    frame_address = ctypes.addressof(frame)
    before = bytes(bus.bytes[state_address + n] for n in range(4)).hex()
    stop = adapter.run(bus, NoArchitecture(), frame, artifact_root=artifact_root,
                       map_directory=producer_directory, boundary=0x400100)
    assert frame.error == 0 and frame.pc == 0x400100, (stop, frame.pc, frame.error)
    assert frame.sp == stack + 0x5000 and frame.x[0] == manager
    assert int.from_bytes(bytes(bus.bytes[state_address + n] for n in range(4)), 'little') == 2
    assert int.from_bytes(bytes(bus.bytes[transition_count + n] for n in range(4)), 'little') == 8
    producer_accesses = list(bus.accesses)
    producer_frame = dict(pc=hex(frame.pc), sp=hex(frame.sp), x0=hex(frame.x[0]),
                          x1=int(frame.x[1]), x2=int(frame.x[2]), error=int(frame.error))
    # Explicit next invocation ABI on the SAME caller Frame and Bus. No endpoint
    # state or counter memory is rewritten between the two target executions.
    frame.pc, frame.x[0], frame.x[3], frame.x[30] = 0x1917C, manager, command, 0x400000
    marker = len(bus.accesses)
    next_stop = handler_adapter.run(bus, NoArchitecture(), frame,
        artifact_root=artifact_root, map_directory=handler_directory, boundary=0x400000)
    assert ctypes.addressof(frame) == frame_address
    assert frame.error == 2 and frame.pc == 0x935B4, (next_stop, frame.pc, frame.error)
    assert frame.x[24] == 1
    assert int.from_bytes(bytes(bus.bytes[send_count + n] for n in range(4)), 'little') == 10
    state_writes = [x for x in producer_accesses if x[0] == 'w' and x[2] == state_address]
    state_reads = [x for x in bus.accesses[marker:] if x[0] == 'r' and x[2] == state_address]
    assert state_writes == [('w', 0x1A578, state_address, 4, '02000000')]
    assert state_reads[:2] == [('r', 0x19244, state_address, 4, '02000000'),
                              ('r', 0x19284, state_address, 4, '02000000')]
    result = dict(status='PASS', cases=1, producer_input=dict(manager=hex(manager),
        endpoint=endpoint, new_state=new_state, source='Explicit function parameters; observed in-firmware direct call supplies state 0, not this case state 2'),
        initial_state_bytes=before, producer_return=producer_frame,
        produced_state=dict(address=hex(state_address), pc='0x1a578', value=2),
        transition_counter=dict(address=hex(transition_count), before=7, after=8),
        send_counter=dict(address=hex(send_count), before=9, after=10),
        handler_stop=dict(pc=hex(frame.pc), error=int(frame.error), ring_mode=int(frame.x[24]),
            x0=hex(frame.x[0]), x1=hex(frame.x[1]), x2=hex(frame.x[2]), sp=hex(frame.sp)),
        same_frame_and_bus=True, state_write_then_handler_reads=state_writes + state_reads,
        producer_accesses=producer_accesses, handler_accesses=bus.accesses[marker:],
        remaining_inputs='Manager backing memory/lifetime, endpoint/newState parameters, ring pointers, command, stack and canary are explicit fixture inputs; memset 0x935b4 remains unimplemented.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', cases=1, produced_state=2,
                          handler_stop=hex(frame.pc), same_frame_and_bus=True)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--producer-directory', required=True, type=Path)
    p.add_argument('--handler-directory', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    check(a.payload, a.artifact_root, a.producer_directory, a.handler_directory, a.output)
