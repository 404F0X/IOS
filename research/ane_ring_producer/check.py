"""One new case: real full constructor and finite-heap allocation feed the same message chain."""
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


class NotificationBoundaryMemory(Memory):
    def __init__(self, payload):
        super().__init__(payload)
        self.doorbell_attempts = []
        self.atomic_active = False
        self.atomic_events = []

    def atomic_begin(self):
        assert not self.atomic_active
        self.atomic_active = True

    def atomic_end(self):
        self.atomic_active = False

    def write(self, address, data):
        if address == 0x40000000:
            self.failed_beat = (address, len(data))
            self.doorbell_attempts.append(dict(pc=hex(self.pc), address=hex(address), value=data.hex()))
            raise KeyError(('unbound notification address', self.pc, address, data.hex()))
        return super().write(address, data)


class ExplicitArchitecture:
    def operation(self, pc, word, a, b):
        if (pc, word) == (0x93588, 0xD50B7423):
            return 64  # Explicit fixture granule used by the accepted fill dependency.
        raise KeyError(('unprovided architecture', pc, word, a, b))


def check(payload, artifact_root, producer_directory, map_directory, output):
    raw = payload.read_bytes()
    bus, arch = NotificationBoundaryMemory(raw), ExplicitArchitecture()
    def emit(row):
        assert row[0] == 'event' and ((row[1] == 0x93588 and row[2] == 3) or (row[1] in (0x9BAF8,0x9B97C) and row[2] == 4)), row
        if row[2] == 4:
            assert bus.atomic_active
            bus.atomic_events.append(row)
            bus.atomic_end()
        return True
    bus.emit = emit
    abi = handler_adapter.load_abi(artifact_root)
    manager, message, stack = 0x200000, 0x210000, 0x300000
    command, endpoint, state, resource = message + 0x14, 2, 1, 0x240000
    ready, old_free = 0x241000, 0x241020
    record = manager + endpoint * 0x1130
    slot = manager + endpoint * 8 + 0x47EC
    bus.put(manager, bytes([0xAA]) * 0x5000)
    bus.put(stack, bytes([0xA5]) * 0x5100)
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
    bus.put(ring, bytes([0xAA])*0xA8)
    root, heap, small, large = 0x260000, 0x260100, 0x270000, 0x270100
    # Existing finite heap/free-list and unlocked mutex; allocations are target code.
    heap_fields = [(0x50A408,'<Q',heap),(0x50A418,'<Q',0),(0xD9E28,'<Q',0x310000),
        (heap+0x90,'<Q',small),
        (small,'<Q',0x21),(small+8,'<Q',0),(small+0x10,'<Q',large),
        (small+0x18,'<Q',0x20),(small+0x20,'<Q',2),
        (large,'<Q',0x39),(large+8,'<Q',small),(large+0x10,'<Q',0),
        (large+0x30,'<Q',0x38),(large+0x38,'<Q',2),
        (manager+0x10,'<Q',root),(root+0x20,'<Q',0),(root+0x28,'<Q',0),
        (0x50858C,'<B',1),(0x508730,'<Q',0),(0x508738,'<Q',0),
        (0x508740,'<Q',0),(0x508720,'<Q',0)]
    bus.put(large+8,bytes([0xAA])*0x30)
    bus.put(small+8,bytes([0xAA])*0x18)
    ring_fields = [(0xD9D70,'<I',0)]  # Remaining explicit architecture switch.
    for address, fmt, value in fields + pool + packet + ring_fields + heap_fields:
        bus.put(address, struct.pack(fmt, value))
    bus.put(0xD4E90, read_va(raw, macho(raw)['segments'], 0xD4E90, 8))
    bus.put(0xD45A0, read_va(raw, macho(raw)['segments'], 0xD45A0, 8))
    bus.put(0xD9CB0, struct.pack('<Q', 0x4F5A7B6C89102132))
    frame = abi.Frame()
    frame.x[:] = [0x100 + n for n in range(31)]
    frame.pc,frame.sp,frame.x[30] = 0x261A4,stack+0x5000,0x400200
    frame.x[0:8] = (ring,0xC29E1,manager,shared,0x10C0,0,0xFFFFFFFF,0)
    constructor_parameters = dict(x0=hex(ring),x1='0xc29e1',x2=hex(manager),x3=hex(shared),
        w4='0x10c0',w5=0,w6='0xffffffff',x7=0,notification_address='0x40000000',
        notification_value=8,initialize_shared_header=1,
        provenance='Explicit upstream constructor arguments and an existing finite heap/parent descriptor; notification address is unbound, not identified as target MMIO.')
    for address,fmt,value in [(frame.sp,'<Q',0x40000000),(frame.sp+8,'<I',8),
        (frame.sp+0xC,'<B',1),(frame.sp+0x10,'<Q',0)]:
        bus.put(address,struct.pack(fmt,value))
    frame_address=ctypes.addressof(frame)
    stop=adapter.run(bus,arch,frame,artifact_root=artifact_root,
        map_directory=map_directory,boundary=0x400200)
    assert frame.error==0 and frame.pc==0x400200,(stop,hex(frame.pc),frame.error,bus.failed_beat)
    constructor_accesses=list(bus.accesses)
    def get(address,width):
        return int.from_bytes(bytes(bus.bytes[address+n] for n in range(width)),'little')
    assert frame.x[0]==ring and frame.sp==stack+0x5000
    assert (get(ring+0x40,8),get(ring+0x98,8),get(ring+0xA0,4))==(shared,0x40000000,8)
    assert get(ring+0x50,4)==0x1000 and get(shared,4)==0x1000 and get(shared+4,4)==0x70000
    assert get(shared+0x40,4)==0 and get(shared+0x80,4)==0
    assert get(heap+0x90,8)==0 and get(0x50A418,8)==0
    assert get(manager+0x10,8)==root and get(ring+0x10,8)==large+8
    assert get(root+0x20,8)==small+8 and get(root+0x28,8)==1
    produced_writes = [a for a in constructor_accesses if a[0]=='w' and
        a[2] in (ring+0x40,ring+0x50,ring+0x98,ring+0xA0,shared,shared+4)]
    assert ('w',0x25EB4,ring+0x40,8,'0000250000000000') in produced_writes
    assert ('w',0x25EC8,ring+0x98,8,'0000004000000000') in produced_writes
    assert ('w',0x25ECC,ring+0xA0,4,'08000000') in produced_writes
    assert [row[1] for row in bus.atomic_events]==[0x9BAF8,0x9B97C]*2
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
    assert value(shared+0x40, 4) == 0
    assert value(ring+0x7C, 4) == 0  # Notification faults before success-counter update.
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
        new_instructions=721, constructor_parameters=constructor_parameters,
        constructor_accesses=constructor_accesses, produced_field_writes=produced_writes,
        atomic_events=bus.atomic_events,
        allocation_result=dict(descriptor=hex(get(ring+0x10,8)),parent_link=hex(get(root+0x20,8)),
            remaining_free_head=hex(get(heap+0x90,8)),mutex_final=hex(get(0x50A418,8))),
        finite_heap_inputs=[[hex(a),fmt,hex(v)] for a,fmt,v in heap_fields],
        constructor_produced_fields={hex(ring+off):hex(get(ring+off,width)) for off,width in ((0x40,8),(0x50,4),(0x98,8),(0xA0,4))},
        new_fixture_fields=[[hex(a),fmt,hex(v)] for a,fmt,v in ring_fields],
        provenance='Full constructor entry and real finite-heap allocation produce writer/shared-header fields; heap/free-list, parent descriptor, mutex owner and constructor arguments are explicit fixtures. Cache-enable global 0xd9d70=0 remains explicit. Notification address has no device identity.',
        ring_writes=ring_writes, copy_write_count=len(copy_writes), cache_global_reads=cache_reads,
        local_ring_accesses=[a for a in accesses if 0x26294<=a[1]<0x26874],
        actual_record=dict(address=hex(record_address),payload_source=hex(buffer),
            payload_length=0xD4,record_length=0xE4,reserved_length=0x100,
            payload_matches_actual_message=True,raw=data(record_address,0x100).hex()),
        state=dict(read_offset=0,write_offset_before=0,write_offset_after=0x100,
            successful_write_counter_before=0,successful_write_counter_after=0),
        stop=dict(pc=hex(frame.pc),error=int(frame.error),sp=hex(frame.sp),lr=hex(frame.x[30]),
            x8=hex(frame.x[8]),w9=hex(frame.x[9]&0xffffffff),
            instruction='str w9,[x8]',required_external_operation='write32(0x40000000,8)',
            address_source='writer+0x98',value_source='writer+0xa0',
            doorbell_attempts=bus.doorbell_attempts),
        remaining='Unbound notification write is unmapped and has no side effect. Upstream external constructor command, runtime heap initialization and cache-enabled architecture semantics remain explicit inputs.',
        all_message_path_accesses=accesses)
    output.mkdir(parents=True,exist_ok=True)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=1,next_pc=hex(frame.pc),
        write_offset=hex(value(shared+0x80,4)),payload_bytes=0xD4,
        unbound_notification='write32(0x40000000,8)',same_frame_and_bus=True)))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--artifact-root',required=True,type=Path)
    p.add_argument('--producer-directory',required=True,type=Path)
    p.add_argument('--map-directory',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.artifact_root,a.producer_directory,a.map_directory,a.output)
