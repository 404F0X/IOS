"""One new same-Frame message-chain case through ring publication to an unmapped doorbell."""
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


class DoorbellBoundaryMemory(Memory):
    def __init__(self, payload):
        super().__init__(payload)
        self.doorbell_attempts = []

    def write(self, address, data):
        if address == 0x40000000:
            self.failed_beat = (address, len(data))
            self.doorbell_attempts.append(dict(pc=hex(self.pc), address=hex(address), value=data.hex()))
            raise KeyError(('explicit doorbell boundary', self.pc, address, data.hex()))
        return super().write(address, data)


class ExplicitArchitecture:
    def operation(self, pc, word, a, b):
        if (pc, word) == (0x93588, 0xD50B7423):
            return 64  # Explicit fixture granule used by the accepted fill dependency.
        raise KeyError(('unprovided architecture', pc, word, a, b))


def check(payload, artifact_root, producer_directory, map_directory, output):
    raw = payload.read_bytes()
    bus, arch = DoorbellBoundaryMemory(raw), ExplicitArchitecture()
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
    ring, shared = 0x230000, 0x250000
    # Finite explicit RAM state; no MMIO backing is supplied.
    bus.put(shared, bytes([0xCC]) * 0x10C0)
    ring_fields = [(ring + 8, '<I', 0), (ring + 0x40, '<Q', shared),
        (ring + 0x50, '<I', 0x1000), (ring + 0x54, '<B', 0),
        (ring + 0x58, '<Q', 0), (ring + 0x7C, '<I', 3),
        (ring + 0x98, '<Q', 0x40000000), (ring + 0xA0, '<I', 8),
        (shared, '<I', 0x1000), (shared + 4, '<I', 0x60000),
        (shared + 0x40, '<I', 0x400), (shared + 0x80, '<I', 0),
        # Explicit cache-disabled runtime fixture; not an inference from __DATA.
        (0xD9D70, '<I', 0)]
    for address, fmt, value in fields + pool + packet + ring_fields:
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
    assert frame.error == 1 and frame.pc == 0x267CC, (stop, frame.pc, frame.error)
    assert bus.doorbell_attempts == [dict(pc='0x267cc', address='0x40000000', value='08000000')]
    assert frame.x[8] == 0x40000000 and frame.x[9] == 8
    assert bus.failed_beat == (0x40000000, 4)
    accesses = bus.accesses[marker:]
    def data(address, width):
        return bytes(bus.bytes[address+n] for n in range(width))
    def value(address, width):
        return int.from_bytes(data(address, width), 'little')
    buffer, record_address = stack + 0x4B10, shared + 0xC0
    assert data(record_address, 12) == struct.pack('<III', 0, 0xD4, 0)
    assert data(record_address+12, 4) == bytes([0xCC])*4
    assert data(record_address+0x10, 0xD4) == data(buffer, 0xD4)
    assert data(record_address+0xE4, 0x1C) == bytes([0xCC])*0x1C
    assert value(shared+0x80, 4) == 0x100
    assert value(shared+0x40, 4) == 0x400
    assert value(ring+0x7C, 4) == 3  # Notification faults before success-counter update.
    assert value(buffer+0x24, 2) == 5 and value(buffer+0xC, 4) == 42
    ring_writes = [a for a in accesses if a[0]=='w' and a[1] in (0x2673C,0x26740,0x26760)]
    assert ring_writes == [('w',0x2673C,record_address,4,'00000000'),
        ('w',0x2673C,record_address+4,4,'d4000000'),
        ('w',0x26740,record_address+8,4,'00000000'),
        ('w',0x26760,shared+0x80,4,'00010000')], ring_writes
    copy_writes = [a for a in accesses if a[0]=='w' and 0x936D0<=a[1]<0x93974
                   and shared<=a[2]<shared+0x10C0]
    assert copy_writes and all(record_address+0x10<=a[2] and a[2]+a[3]<=record_address+0xE4
                               for a in copy_writes)
    cache_reads = [a for a in accesses if a[0]=='r' and a[2]==0xD9D70]
    assert [a[1] for a in cache_reads] == [0x95A68,0x95978,0x95978]
    report = dict(status='PASS',cases=1,entry='0x25b90',same_frame_and_bus=True,
        new_instructions=567, new_fixture_fields=[[hex(a),fmt,hex(v)] for a,fmt,v in ring_fields],
        provenance='Explicit finite writer/shared-RAM/header/notification fixture. Cache-enable global 0xd9d70=0 is an explicit runtime case input, not inferred from payload zeros. Existing manager/message/pool inputs remain explicit fixtures.',
        ring_writes=ring_writes, copy_write_count=len(copy_writes), cache_global_reads=cache_reads,
        local_ring_accesses=[a for a in accesses if 0x26294<=a[1]<0x26874],
        actual_record=dict(address=hex(record_address),payload_source=hex(buffer),
            payload_length=0xD4,record_length=0xE4,reserved_length=0x100,
            payload_matches_actual_message=True,raw=data(record_address,0x100).hex()),
        state=dict(read_offset=0x400,write_offset_before=0,write_offset_after=0x100,
            successful_write_counter_before=3,successful_write_counter_after=3),
        stop=dict(pc=hex(frame.pc),error=int(frame.error),sp=hex(frame.sp),lr=hex(frame.x[30]),
            x8=hex(frame.x[8]),w9=hex(frame.x[9]&0xffffffff),
            instruction='str w9,[x8]',required_external_operation='write32(0x40000000,8)',
            address_source='writer+0x98',value_source='writer+0xa0',
            doorbell_attempts=bus.doorbell_attempts),
        remaining='Doorbell is unmapped and has no side effect. Runtime shared-header production, cache-enabled architecture semantics and notification implementation are outside this case.',
        all_message_path_accesses=accesses)
    output.mkdir(parents=True,exist_ok=True)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=1,next_pc=hex(frame.pc),
        write_offset=hex(value(shared+0x80,4)),payload_bytes=0xD4,
        doorbell='write32(0x40000000,8)',same_frame_and_bus=True)))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--artifact-root',required=True,type=Path)
    p.add_argument('--producer-directory',required=True,type=Path)
    p.add_argument('--map-directory',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.artifact_root,a.producer_directory,a.map_directory,a.output)
