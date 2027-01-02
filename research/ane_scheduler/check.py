"""One new continuous SET2 receive -> real scheduler -> SVC boundary case."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va
from check_handler import Memory
import handler_adapter
import adapter


class QueueMemory(Memory):
    def __init__(self, payload):
        super().__init__(payload)
        self.atomic_active = False
        self.events = []

    def atomic_begin(self):
        assert not self.atomic_active
        self.atomic_active = True

    def atomic_end(self):
        self.atomic_active = False

    def emit(self, row):
        assert row[0] == 'event'
        if row[2] == 4:
            assert self.atomic_active and row[1] in (0x9A764, 0x9A99C, 0x9AB40), row
            self.atomic_end()
        else:
            assert row[2] == 3 and row[1] in (0x9466C, 0x94670, 0x94708, 0x9B6D8, 0x94754, 0x94760), row
        self.events.append(row)
        return True


class ExplicitDAIF:
    """Finite caller-supplied interrupt-mask state; no scheduling or generic sysreg fallback."""
    def __init__(self, initial):
        self.daif = initial
        self.accesses = []

    def operation(self, pc, word, a, b):
        before = self.daif
        if (pc, word) in ((0x9466C, 0xD53B4228), (0x9B6D8, 0xD53B4237)):
            result = self.daif
        elif (pc, word) == (0x94670, 0xD50342DF):
            self.daif |= 0x80
            result = 0
        elif (pc, word) == (0x94708, 0xD50342FF):
            self.daif &= ~0x80
            result = 0
        elif (pc, word) == (0x94754, 0xD5384248):
            result = 4  # Explicit CurrentEL=EL1.
        elif (pc, word) == (0x94760, 0xD5384208):
            result = 0  # Explicit SPSel=0, thread using SP_EL0.
        else:
            raise KeyError(('unprovided architecture operation', pc, word, a, b))
        self.accesses.append(dict(pc=hex(pc), word=hex(word), before=hex(before),
                                  after=hex(self.daif), result=hex(result)))
        return result


def check(payload, artifact_root, map_directory, output):
    raw = payload.read_bytes()
    bus, arch = QueueMemory(raw), ExplicitDAIF(0)
    abi = handler_adapter.load_abi(artifact_root)
    frame = abi.Frame()
    frame_address = ctypes.addressof(frame)
    manager, controller, history, packet = 0x200000, 0x220000, 0x230000, 0x2800B8
    size_slot, mapper, thread = 0x240000, 0x260000, 0x310000
    registry, queue, cells, reply = 0x332000, 0x340000, 0x341000, 0x342000
    priority, ready_head = 3, 0x50A5B8 + 3 * 0x10
    physical_in, physical_out = 0x900002000, 0x900004000
    virtual_in, virtual_out = 0x250000, 0x252000
    notify, notify_value = 0x6E6F746966790000, 0x13579BDF
    for address, size in ((manager, 0x5000), (controller, 0x300), (history, 0x100),
                          (mapper, 0x78), (packet, 0x30), (0x300000, 0x5100),
                          (thread, 0x50), (registry, 0x10), (queue, 0x38),
                          (cells, 4 * 9), (reply, 8)):
        bus.put(address, bytes([0xAA]) * size)

    def get(address, size):
        return int.from_bytes(bytes(bus.bytes[address + n] for n in range(size)), 'little')

    fields = [(controller + 0x108, '<Q', history), (controller + 0x110, '<I', 5),
        (controller + 0x114, '<I', 16), (controller + 0x160, '<Q', manager),
        (controller + 0x1B0, '<B', 0), (controller + 0x244, '<B', 0),
        (controller + 0x245, '<B', 1), (size_slot, '<Q', 0x30),
        (0x508848, '<Q', 0), (0x508828, '<Q', 0), (0x508718, '<Q', mapper),
        (mapper, '<Q', 0xD4D58), (mapper + 0x60, '<Q', 0x900000000),
        (mapper + 0x68, '<Q', 0x100000), (mapper + 0x70, '<Q', physical_in - virtual_in),
        (manager, '<Q', 0xD4508), (manager + 0x194, '<I', 10),
        (manager + 0x108, '<Q', 1), (manager + 0x110, '<Q', 7),
        (manager + 0xE8, '<Q', 0), (manager + 0xF0, '<B', 0),
        (manager + 0x68, '<Q', queue), (manager + 0x78, '<Q', reply),
        (0xD9E28, '<Q', thread), (thread + 0x10, '<Q', 1),
        (thread, '<Q', 0), (thread + 8, '<Q', ready_head),
        (thread + 0x28, '<B', priority), (thread + 0x2A, '<B', 0),
        (ready_head, '<Q', thread), (ready_head + 8, '<Q', thread),
        (0x50A5A8, '<Q', 1 << priority), (0x50A5B0, '<I', 1),
        (0x50AE18, '<I', 2), (0x50AE10, '<Q', registry),
        (registry, '<Q', 0), (registry + 8, '<Q', thread),
        (0x50A5A0, '<I', 0), (0x50AC34, '<I', 0),
        (0x50AB18, '<Q', 0), (0x50AC28, '<I', 0),
        (queue, '<I', 4), (queue + 8, '<Q', 8),
        (queue + 0x10, '<I', 0), (queue + 0x14, '<I', 0),
        (queue + 0x18, '<Q', cells), (queue + 0x20, '<Q', 0),
        (queue + 0x28, '<Q', 0), (queue + 0x30, '<Q', 0),
        (reply, '<Q', 0), (0xD9CB0, '<Q', 0x4F5A7B6C89102132)]
    packet_fields = [(4, '<H', 0x2A), (8, '<I', 0), (0xC, '<Q', physical_in),
        (0x14, '<I', 0x10C0), (0x18, '<Q', physical_out), (0x20, '<I', 0x20C0),
        (0x24, '<Q', notify), (0x2C, '<I', notify_value)]
    fields += [(packet + off, fmt, value) for off, fmt, value in packet_fields]
    fields += [(cells + slot * 9, '<B', 0) for slot in range(4)]
    for address, fmt, value in fields:
        bus.put(address, struct.pack(fmt, value))
    parsed = macho(raw)
    for address in (0xD4D80, 0xD45C0, 0xD4560):
        bus.put(address, read_va(raw, parsed['segments'], address, 8))
    frame.x[:] = [0x100 + n for n in range(31)]
    frame.pc, frame.sp, frame.x[30] = 0x3E280, 0x305000, 0x400200
    frame.x[0:4] = (controller, packet, 0x30, size_slot)
    stop = adapter.run(bus, arch, frame, artifact_root=artifact_root,
                       map_directory=map_directory, boundary=0x9B764)
    assert frame.error == 0 and frame.pc == 0x9B764, (stop, hex(frame.pc), bus.failed_beat)
    assert ctypes.addressof(frame) == frame_address
    node = get(cells + 1, 8)
    wire = node + 8
    assert node == 0x304E08 and get(cells, 1) == 1
    assert get(wire, 8) == 0x04000704 and get(wire + 0x10, 4) == 0xFFFFFFFB
    assert get(node, 8) == reply and get(node + 0x10, 8) == thread
    assert get(queue + 0x10, 4) == 0 and get(queue + 0x14, 4) == 1
    assert get(queue + 0x20, 8) == get(queue + 0x28, 8) == 1
    assert get(reply, 8) == thread and get(manager + 0xE8, 8) == thread
    assert get(manager + 0x110, 8) == 8 and get(manager + 0x194, 4) == 10
    assert get(0x50A5A0, 4) == 0 and get(0x50AC34, 4) == 0 and arch.daif == 0x80
    assert frame.x[30] == 0x9B758
    assert frame.sp == 0x304CE0 and frame.x[21] == 1
    assert get(0x50AC28, 1) == 1
    assert raw[0x9B764+0x4000:0x9B768+0x4000].hex() == "010000d4"
    wait_descriptor = get(thread + 0x18, 8)
    assert wait_descriptor == 0x304D40 and get(wait_descriptor, 8) == reply
    assert get(wait_descriptor + 8, 8) == 0 and get(thread + 0x2A, 1) == 3
    assert get(ready_head, 8) == 0 and get(ready_head + 8, 8) == ready_head
    assert get(0x50A5A8, 8) == 0 and get(0x50A5B0, 4) == 0
    atomics = [e for e in bus.events if e[2] == 4]
    assert len(atomics) == 4 and [e[1] for e in atomics] == [0x9A764, 0x9A99C, 0x9A99C, 0x9AB40]
    assert ('w', 0x23EEC, manager + 0xE8, 8, '0000310000000000') in bus.accesses
    assert not any(a[0] in ('r', 'w') and a[2] == notify for a in bus.accesses)
    assert not any(0x1A72C <= a[1] < 0x1A884 for a in bus.accesses)
    report = dict(status='PASS', cases=1, entry='0x3e280', same_frame_and_bus=True,
        continuous_until_wait=True, invocation_count=1, register_or_pc_injections_after_entry=0,
        explicit_inputs=dict(packet_fields=[[hex(o), f, hex(v)] for o, f, v in packet_fields],
            runtime_fields=[[hex(a), f, hex(v)] for a, f, v in fields], initial_daif='0x0', current_el=1, spsel=0,
            provenance='Finite synthetic controller/mapper/manager, current-thread registry, empty four-cell pointer queue and initially UNSIGNALLED reply event. No barrier return or completed reply token is supplied.'),
        real_chain=['3e280 controller SET2 receive', '3eb44/4063c case2a',
                    '2c128 physical aperture mapping twice', '24570 barrier', '23dec send',
                    '9c040/9bf28 registered current thread', '9108 blocking queue send',
                    '9a690/9a6e0 actual pointer enqueue', '9a97c signal events',
                    '9ab1c initially-unsignalled reply wait',
                    '9abfc publish blocked state and wait descriptor',
                    '9ba40 remove current thread from ready list',
                    '9b6b4 real scheduler critical-section unlock',
                    '9b6c0 scheduler ->94754 thread-mode detection ->9b764 SVC0'],
        produced=dict(node=hex(node), wire=hex(wire), header=hex(get(wire, 8)),
            dispatch_signed=-5, manager_sequence=[7, 8], manager_thread_owner=hex(get(manager + 0xE8, 8)),
            queue_read=0, queue_write=1, cell_valid=1, cell_pointer=hex(node),
            queue_events=[get(queue + 0x20, 8), get(queue + 0x28, 8)],
            reply_event=hex(get(reply, 8)), registry_lock=0, scheduler_lock=0,
            thread_state=3, wait_descriptor=hex(wait_descriptor),
            wait_event=hex(get(wait_descriptor, 8)), ready_mask=0, ready_count=0, reschedule_request=get(0x50AC28, 1)),
        stop=dict(pc=hex(frame.pc), lr=hex(frame.x[30]), sp=hex(frame.sp),
            x0=hex(frame.x[0]), x1=hex(frame.x[1]), x2=hex(frame.x[2]), w3=int(frame.x[3]),
            reason='9b764 SVC #0 actual architectural exception-transition boundary; scheduler set50ac28=1. Barrier remains pending.'),
        next_input='Provide exact exception-register/banked-stack/context storage state for SVC0, then execute target vector and context switch. Initialization94a04 writesVBAR_EL1=92800; runtime binding remains explicit.',
        remaining='SVC exception entry: runtime VBAR_EL1, SP_EL1, TPIDRRO_EL0 and saved exception context; worker dequeue/delivery and reply. Initial DAIF0/CurrentEL1/SPSel0 are explicit inputs, not observations.',
        architecture=arch.accesses, events=bus.events, accesses=bus.accesses)
    output.mkdir(parents=True, exist_ok=True)
    evidence = []
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for start, end in ((0x9B764, 0x9B768), (0x949F8, 0x94A0C), (0x92800, 0x92834)):
        chunk = read_va(raw, parsed['segments'], start, end-start)
        evidence.append(dict(entry=hex(start), end=hex(end), raw=chunk.hex(),
            words=[[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in cs.disasm(chunk,start)]))
    report['exception_boundary_target_bytes'] = evidence
    checkpoint = dict(frame=dict(x=[hex(int(x)) for x in frame.x],
        pc=hex(frame.pc), sp=hex(frame.sp), nzcv=hex(frame.nzcv),
        q=bytes(frame.q).hex()), architecture=dict(daif=arch.daif,current_el=1,spsel=0), ram=[])
    addresses = sorted(bus.bytes)
    cursor = 0
    while cursor < len(addresses):
        start = addresses[cursor]
        end = cursor+1
        while end < len(addresses) and addresses[end] == addresses[end-1]+1:
            end += 1
        checkpoint['ram'].append(dict(address=hex(start), data=bytes(bus.bytes[a] for a in addresses[cursor:end]).hex()))
        cursor = end
    (output / 'checkpoint.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    (output / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', cases=1, continuous=True, new_pc=hex(frame.pc),
                         barrier_queued=True, conversion_reached=False)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--map-directory', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    check(a.payload, a.artifact_root, a.map_directory, a.output)
