"""One new same-Frame message-chain case using target queue mutation and index return."""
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
            return 64  # Explicit fixture granule used by the accepted fill dependency.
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
    ready, old_free = 0x241000, 0x241020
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
        (slot, '<Q', resource), (manager + 0x26C, '<I', 41), (manager + 0x180, '<B', 0)]
    # Finite serialized object fixture. These are field inputs, never a service return.
    pool = [(resource + 0x18, '<Q', old_free), (resource + 0x20, '<Q', ready),
        (resource + 0x28, '<Q', ready), (resource + 0x30, '<Q', 1),
        (resource + 0x38, '<Q', 0), (resource + 0x40, '<Q', 16),
        (ready, '<Q', 0), (ready + 8, '<Q', 6)]
    packet = [(message, '<Q', 0x04000044), (message + 0x10, '<I', 6),
        (command + 0x10, '<I', endpoint), (command + 0x14, '<I', 0x11223344),
        (command + 0x18, '<I', 0), (command + 0x3C, '<I', 0)]
    for address, fmt, value in fields + pool + packet:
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
    assert frame.error == 2 and frame.pc == 0x26294, (stop, frame.pc, frame.error)
    accesses = bus.accesses[marker:]
    local = [a for a in accesses if 0x22C64 <= a[1] < 0x22D20 or 0x2082C <= a[1] < 0x20870]
    writes = [a for a in local if a[0] == 'w' and (resource <= a[2] < resource + 0x48 or a[2] == ready)]
    expected = [('w', 0x20838, resource + 0x20, 8, '0000000000000000'),
        ('w', 0x20840, resource + 0x28, 8, '0000000000000000'),
        ('w', 0x20850, ready, 8, '2010240000000000'),
        ('w', 0x20854, resource + 0x18, 8, '0010240000000000'),
        ('w', 0x2085C, resource + 0x30, 8, '0000000000000000'),
        ('w', 0x22C98, resource + 0x38, 8, '0100000000000000')]
    assert writes == expected, writes
    def value(address, width):
        return int.from_bytes(bytes(bus.bytes[address + n] for n in range(width)), 'little')
    buffer = frame.sp + 0x20
    assert frame.x[0] == 0x230000 and frame.x[1] == buffer
    assert tuple(frame.x[2:5]) == (0xD4, 0, 0) and frame.x[30] == 0x19C00
    assert value(buffer + 0x24, 2) == 5
    assert value(buffer + 0xC, 4) == 42 and value(manager + 0x26C, 4) == 42
    buffer_writes = [a for a in accesses if a[0] == 'w' and a[1] in (0x19838, 0x1983C)]
    assert buffer_writes == [('w', 0x19838, buffer + 0x24, 2, '0500'),
                             ('w', 0x1983C, buffer + 0xC, 4, '2a000000')]
    report = dict(status='PASS', cases=1, entry='0x25b90', same_frame_and_bus=True,
        new_instructions=64, new_inputs=dict(resource=hex(resource),
            fields=[[hex(a), fmt, hex(v)] for a, fmt, v in pool],
            provenance='Explicit finite serialized pool/node fixture; target code pops encoded value 6, computes index 5 and mutates queue. Manager/message fields and initial state remain explicit fixtures.'),
        local_accesses=local, ordered_pool_writes=writes, caller_buffer_writes=buffer_writes,
        final_pool=dict(free_head=hex(value(resource + 0x18, 8)),
            ready_head=value(resource + 0x20, 8), ready_tail=value(resource + 0x28, 8),
            ready_count=value(resource + 0x30, 8), outstanding=value(resource + 0x38, 8),
            entries=value(resource + 0x40, 8), recycled_node_next=hex(value(ready, 8))),
        buffer=dict(address=hex(buffer), index=5, sequence=42,
            first_0x40=bytes(bus.bytes[buffer + n] for n in range(0x40)).hex()),
        stop=dict(pc=hex(frame.pc), error=int(frame.error), sp=hex(frame.sp),
            lr=hex(frame.x[30]), arguments=[hex(frame.x[n]) for n in range(5)],
            ABI='X0=manager endpoint outbound ring; X1=assembled local message; X2=0xd4 length; X3=0; X4=0'),
        all_message_path_accesses=accesses,
        remaining='0x26294 outbound ring operation; runtime pool production, object lifetime and synchronization remain external inputs. No queue lock or scheduler is present in the two new bodies.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', cases=1, next_pc=hex(frame.pc),
        index=5, counter=42, outstanding=1, same_frame_and_bus=True)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--producer-directory', required=True, type=Path)
    p.add_argument('--map-directory', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    check(a.payload, a.artifact_root, a.producer_directory, a.map_directory, a.output)
