"""One new complete message case reaching the local function's external call."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from check_handler import Memory
from ipc_buffer_validation import read_va
import handler_adapter
import adapter


class ExplicitArchitecture:
    def operation(self, pc, word, a, b):
        if (pc, word) == (0x93588, 0xD50B7423):
            return 64  # Accepted clear dependency's explicit fixture granule.
        raise KeyError(('unprovided architecture', pc, word, a, b))


def check(payload, artifact_root, producer_directory, map_directory, output):
    raw = payload.read_bytes()
    bus, arch = Memory(raw), ExplicitArchitecture()
    def emit(row):
        assert row[0] == 'event' and row[1] == 0x93588 and row[2] == 3
        return True
    bus.emit = emit
    abi = handler_adapter.load_abi(artifact_root)
    manager, message, stack = 0x200000, 0x210000, 0x300000
    command, endpoint, state, resource = message + 0x14, 2, 1, 0x240000
    record = manager + endpoint * 0x1130
    slot = manager + endpoint * 8 + 0x47EC
    bus.put(manager, bytes([0xAA]) * 0x5000)
    bus.put(stack, bytes([0xA5]) * 0x5000)
    fields = [(manager, '<Q', 0xD4508), (manager + 8, '<I', 0),
        (record + state * 4 + 0x135C, '<I', 7),
        (record + state * 0x2C + 0x1384, '<I', 9),
        (manager + endpoint * 8 + 0x280, '<Q', 0x220000),
        (manager + endpoint * 8 + 0x2A0, '<Q', 0x230000),
        (manager + 6 * 8 + 0x1DC, '<I', 11), (manager + 6 * 8 + 0x1E0, '<I', 13),
        # New explicit runtime fields: object pointer, counter and mode. No
        # return value or object internals are supplied for the next service.
        (slot, '<Q', resource), (manager + 0x26C, '<I', 41), (manager + 0x180, '<B', 0)]
    packet = [(message, '<Q', 0x04000044), (message + 0x10, '<I', 6),
        (command + 0x10, '<I', endpoint), (command + 0x14, '<I', 0x11223344),
        (command + 0x18, '<I', 0), (command + 0x3C, '<I', 0)]
    for address, fmt, value in fields + packet:
        bus.put(address, struct.pack(fmt, value))
    bus.put(0xD45A0, read_va(raw, macho(raw)['segments'], 0xD45A0, 8))
    bus.put(0xD9CB0, struct.pack('<Q', 0x4F5A7B6C89102132))
    frame = abi.Frame()
    frame.x[:] = [0x100 + n for n in range(31)]
    frame.pc, frame.sp, frame.x[30] = 0x1A554, stack + 0x5000, 0x400100
    frame.x[0], frame.x[1], frame.x[2] = manager, endpoint, state
    frame_address = ctypes.addressof(frame)
    stop = handler_adapter.run(bus, arch, frame, artifact_root=artifact_root,
        map_directory=producer_directory, boundary=0x400100)
    assert frame.error == 0 and frame.pc == 0x400100, stop
    marker = len(bus.accesses)
    frame.pc, frame.x[0], frame.x[1], frame.x[30] = 0x25B90, manager, message, 0x400000
    stop = adapter.run(bus, arch, frame, artifact_root=artifact_root,
                       map_directory=map_directory, boundary=0x400000)
    assert ctypes.addressof(frame) == frame_address
    assert frame.error == 2 and frame.pc == 0x22C64, (stop, frame.pc, frame.error)
    assert frame.x[0] == resource and frame.x[30] == 0x1A544
    accesses = bus.accesses[marker:]
    new_accesses = [a for a in accesses if 0x1A488 <= a[1] < 0x1A554]
    observed = [a for a in new_accesses if a[2] in (slot, manager + 0x26C, manager + 0x180)]
    expected = [('r', 0x1A4A4, slot, 8, '0000240000000000'),
        ('r', 0x1A4AC, manager + 0x26C, 4, '29000000'),
        ('r', 0x1A4B0, manager + 0x180, 1, '00'),
        ('w', 0x1A4B8, manager + 0x26C, 4, '2a000000')]
    assert observed == expected, observed
    assert int.from_bytes(bytes(bus.bytes[manager + 0x26C + n] for n in range(4)), 'little') == 42
    assert not any(a[0] == 'r' and resource <= a[2] < resource + 0x1000 for a in accesses)
    assert not any(a[0] == 'w' and a[1] == 0x19838 for a in accesses)
    report = dict(status='PASS', cases=1, entry='0x25b90', same_frame_and_bus=True,
        new_inputs=dict(endpoint_source='Actual message+0x24 -> handler W1',
            pointer_slot=hex(slot), pointer_value=hex(resource), counter_before=41, mode=0,
            provenance='Explicit synthetic manager resource-index object pointer/counter/mode; no object internals or external return provided'),
        new_function_accesses=new_accesses, ordered_field_accesses=observed,
        committed_counter=dict(address=hex(manager + 0x26C), before=41, after=42),
        stop=dict(pc=hex(frame.pc), error=int(frame.error), sp=hex(frame.sp),
            lr=hex(frame.x[30]), x0=hex(frame.x[0]),
            ABI='X0=pResourceIndex[endpoint]; caller consumes low16 of result after local return',
            resource_object_memory='not mapped; no service body executed'),
        all_message_path_accesses=accesses,
        remaining='22c64 resource-index operation; mode meaning/object lifetime/runtime source; external message/manager/ring state. No scheduling or concurrency semantics inferred.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', cases=1, next_pc=hex(frame.pc),
        x0=hex(frame.x[0]), counter_after=42, same_frame_and_bus=True)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--producer-directory', required=True, type=Path)
    p.add_argument('--map-directory', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    check(a.payload, a.artifact_root, a.producer_directory, a.map_directory, a.output)
