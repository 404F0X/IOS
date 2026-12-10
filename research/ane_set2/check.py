"""Two new bounded checks: outer SET2 receive and the isolated post-barrier writer."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va
from check_handler import Memory, NoArchitecture
import handler_adapter
import adapter


class SerializedMemory(Memory):
    def __init__(self, payload):
        super().__init__(payload)
        self.atomic_active = False
        self.atomic_events = []

    def atomic_begin(self):
        assert not self.atomic_active
        self.atomic_active = True

    def atomic_end(self):
        self.atomic_active = False

    def emit(self, row):
        assert row[0] == 'event' and row[1] == 0x9BAF8 and row[2] == 4, row
        assert self.atomic_active
        self.atomic_events.append(row)
        self.atomic_end()
        return True


def check(payload, artifact_root, map_directory, output):
    raw = payload.read_bytes()
    bus = SerializedMemory(raw)
    abi = handler_adapter.load_abi(artifact_root)
    frame = abi.Frame()
    frame_address = ctypes.addressof(frame)
    manager, controller, history = 0x200000, 0x220000, 0x230000
    size_slot, mapper = 0x240000, 0x260000
    ap, driver, endpoint = 0x280000, 0x290000, 0
    packet = ap + endpoint * 0xA0 + 0xB8
    physical_in, physical_out = 0x900002000, 0x900004000
    virtual_in, virtual_out = 0x250000, 0x252000
    aperture_base, aperture_span = 0x900000000, 0x100000
    displacement = physical_in - virtual_in
    # Deliberately unbound notification bytes. Neither case dereferences them.
    notify, notify_value = 0x6E6F746966790000, 0x13579BDF
    for address, size in ((manager, 0x5000), (controller, 0x300), (history, 0x100),
                          (mapper, 0x78), (ap, 0x300), (driver, 0x100),
                          (0x300000, 0x5100), (0x350000, 0x5100), (0x330000, 0x20)):
        bus.put(address, bytes([0xAA]) * size)

    def put(address, fmt, value):
        bus.put(address, struct.pack(fmt, value))

    def data(address, size):
        return bytes(bus.bytes[address + n] for n in range(size))

    def get(address, size):
        return int.from_bytes(data(address, size), 'little')

    runtime_fields = [(ap + 0x220, '<Q', driver), (driver + 0x96, '<B', 1),
        (controller + 0x108, '<Q', history), (controller + 0x110, '<I', 5),
        (controller + 0x114, '<I', 16), (controller + 0x160, '<Q', manager),
        (controller + 0x1B0, '<B', 0), (controller + 0x244, '<B', 0),
        (controller + 0x245, '<B', 1), (size_slot, '<Q', 0x30),
        (0x508848, '<Q', 0), (0x508828, '<Q', 0), (0x508718, '<Q', mapper),
        (mapper, '<Q', 0xD4D58), (mapper + 0x60, '<Q', aperture_base),
        (mapper + 0x68, '<Q', aperture_span), (mapper + 0x70, '<Q', displacement),
        (manager, '<Q', 0xD4508), (manager + 0x194, '<I', 10),
        (manager + 0x110, '<Q', 7), (manager + 0x47E0, '<Q', 0x330000),
        (0x330000, '<Q', 0), (0xD9E28, '<Q', 0x310000),
        (0xD9CB0, '<Q', 0x4F5A7B6C89102132)]
    for address, fmt, value in runtime_fields:
        put(address, fmt, value)
    packet_fields = [(8, '<I', endpoint), (0xC, '<Q', physical_in),
        (0x14, '<I', 0x10C0), (0x18, '<Q', physical_out),
        (0x20, '<I', 0x20C0), (0x24, '<Q', notify), (0x2C, '<I', notify_value)]
    # The opcode starts invalid; only actual AP instructions produce 0x2a.
    put(packet + 4, '<H', 0xFFFF)
    for offset, fmt, value in packet_fields:
        put(packet + offset, fmt, value)
    for address in (0xD4D80, 0xD45C0, 0xD4560):
        bus.put(address, read_va(raw, macho(raw)['segments'], address, 8))
    frame.x[:] = [0x100 + n for n in range(31)]
    frame.pc, frame.sp = 0xFFFFFE0008F05FC0, 0x305000
    frame.x[19], frame.x[24] = ap, endpoint
    stop = adapter.run(bus, NoArchitecture(), frame, artifact_root=artifact_root,
                       map_directory=map_directory, boundary=0xFFFFFE0008EAF31C)
    assert frame.error == 0 and frame.pc == 0xFFFFFE0008EAF31C, stop
    assert get(packet + 4, 2) == 0x2A and get(ap + 0x40, 4) == 4
    ap_accesses = list(bus.accesses)

    # An explicit transport boundary delivers the same 0x30 bytes. No IPC
    # transport completion is emulated; the same finite byte storage is used.
    marker = len(bus.accesses)
    frame.pc, frame.sp, frame.x[30] = 0x3E280, 0x305000, 0x400200
    frame.x[0:4] = (controller, packet, 0x30, size_slot)
    stop = adapter.run(bus, NoArchitecture(), frame, artifact_root=artifact_root,
                       map_directory=map_directory, boundary=0x24570)
    assert frame.error == 0 and frame.pc == 0x24570, (stop, hex(frame.pc), bus.failed_beat)
    assert ctypes.addressof(frame) == frame_address
    assert (frame.x[0], frame.x[22], frame.x[23]) == (manager, virtual_in, virtual_out)
    assert frame.x[30] == 0x40784
    assert get(controller + 0x1E8, 4) == 0x2A
    assert get(controller + 0x1EC, 4) == 0x30 and get(controller + 0x1F8, 8) == packet
    assert get(controller + 0x110, 4) == 6 and get(history + 0x50, 4) == 0x2A
    receiver_accesses = list(bus.accesses[marker:])
    assert len([a for a in receiver_accesses if a[0] == 'r' and a[1] == 0x2C160]) == 2
    assert ('r', 0x3E344, 0x4245C + 0x2A * 4, 4, '04080000') in receiver_accesses
    received = dict(pc=hex(frame.pc), lr=hex(frame.x[30]), x0=hex(frame.x[0]),
                    mapped_read=hex(frame.x[22]), mapped_write=hex(frame.x[23]),
                    reason='Real pre-setup IPC barrier vtable slot +b8. Completion is not supplied.')
    produced_read, produced_write = int(frame.x[22]), int(frame.x[23])

    # Independent post-barrier writer invocation. Reuse the target-produced
    # mapped values and retained packet bytes, but do not resume/complete the
    # blocked receiver or inject a return from 24570. The case begins at the
    # explicit block ABI 40784, and actual caller instructions form all eight
    # converter arguments plus its stack arguments.
    marker = len(bus.accesses)
    frame.pc, frame.sp = 0x40784, 0x355000
    frame.x[20], frame.x[21] = controller, packet
    frame.x[22], frame.x[23] = produced_read, produced_write
    stop = adapter.run(bus, NoArchitecture(), frame, artifact_root=artifact_root,
                       map_directory=map_directory, boundary=0x23DEC)
    assert frame.error == 0 and frame.pc == 0x23DEC, (stop, hex(frame.pc), bus.failed_beat)
    assert ctypes.addressof(frame) == frame_address
    local_sp = 0x355000 - 0x140
    wire = local_sp + 0x10
    command = wire + 0x14
    assert frame.x[0] == manager and frame.x[1] == local_sp + 8
    assert frame.x[2] == 0xFFFFFFFF and frame.x[30] == 0x1A7F8
    assert get(wire, 8) == 0x0400074C and get(wire + 0x10, 4) == 2
    expected = [(0x10, 4, endpoint), (0x14, 8, virtual_in), (0x1C, 4, 0x10C0),
        (0x20, 8, virtual_out), (0x28, 4, 0x20C0), (0x2C, 8, notify),
        (0x34, 4, notify_value), (0x38, 4, 0x68),
        (0x3C, 8, 0x50160098C), (0x44, 4, 0x100)]
    for offset, width, value in expected:
        assert get(command + offset, width) == value, (hex(offset), hex(get(command + offset, width)))
    assert get(manager + 0x194, 4) == 11 and get(manager + 0x110, 8) == 8
    assert get(0x330000, 8) == 0x310000 and len(bus.atomic_events) == 1
    writer_accesses = bus.accesses[marker:]
    assert all(not (a[0] in ('r', 'w') and a[2] == notify) for a in bus.accesses)
    report = dict(status='PASS', cases=2, same_frame_and_bus=True,
        explicit_boundaries='AP transport delivery and a separate post-barrier block invocation; not a continuous execution across either unimplemented service.',
        fixture=dict(endpoint=endpoint, packet_fields=[[hex(o), f, hex(v)] for o, f, v in packet_fields],
                     aperture=dict(base=hex(aperture_base), span=hex(aperture_span), displacement=hex(displacement)),
                     source='Synthetic AP packet/runtime object fields and finite unlocked manager mutex. Notification bytes are deliberately unbound. Physical mapping results, opcodes and internal fields are target-produced.'),
        ap_writer=dict(entry='0xfffffe0008f05fc0', stop='0xfffffe0008eaf31c', accesses=ap_accesses),
        receiver=dict(entry='0x3e280', stop=received, accesses=receiver_accesses),
        converter=dict(entry='0x40784 isolated post-barrier block ABI', target_function='0x1a72c',
            command=hex(command), wire=hex(wire), raw_wire=data(wire, 0x5C).hex(),
            fields=[[hex(o), w, hex(v)] for o, w, v in expected],
            manager_sequence=[7, 8], sent_counter=[10, 11], mutex_owner=hex(get(0x330000, 8)),
            stop=dict(pc=hex(frame.pc), lr=hex(frame.x[30]), x0=hex(frame.x[0]),
                      x1=hex(frame.x[1]), w2=hex(frame.x[2]), service='Real manager vtable +58 ->23dec queued send'),
            accesses=writer_accesses, atomic_events=bus.atomic_events),
        remaining='Actual AP packet/runtime aperture, barrier/queue scheduler state and notification device binding. No barrier completion or queue delivery has been fabricated.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', cases=2, receiver_stop='0x24570', converter_stop='0x23dec',
                         legacy_dispatch=2, notification_dereferenced=False)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--map-directory', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    check(a.payload, a.artifact_root, a.map_directory, a.output)
