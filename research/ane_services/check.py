"""One complete new message-path case through the target initialization body."""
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


class ObservedMemory(Memory):
    def __init__(self, payload):
        super().__init__(payload)
        self.buffer = None
        self.before_clear = None
        self.after_clear = None

    def write(self, address, value):
        if self.pc == 0x93560 and self.buffer is None:
            self.buffer = address
            self.before_clear = bytes(self.bytes[address + n] for n in range(0x400))
        super().write(address, value)

    def read(self, address, width):
        if self.pc == 0x194E8 and self.after_clear is None:
            self.after_clear = bytes(self.bytes[self.buffer + n] for n in range(0x400))
        return super().read(address, width)


class ExplicitZeroBlockArchitecture:
    """Fixture supplies a 64B DC ZVA granule; target lift performs its writes."""
    def __init__(self):
        self.events = []

    def operation(self, pc, word, a, b):
        if pc != 0x93588 or word != 0xD50B7423:
            raise KeyError(('unprovided architecture input', pc, word, a, b))
        self.events.append(dict(pc=hex(pc), word=hex(word), address=hex(a), granule=64))
        return 64


def check(payload, artifact_root, producer_directory, map_directory, output):
    raw = payload.read_bytes()
    bus, arch = ObservedMemory(raw), ExplicitZeroBlockArchitecture()
    # DC events are already an explicit architecture dependency of the accepted
    # machine. Permit its observation record, not any other hardware event.
    def emit(row):
        assert row[0] == 'event' and row[1] == 0x93588 and row[2] == 3
        return True
    bus.emit = emit
    abi = handler_adapter.load_abi(artifact_root)
    manager, message, stack = 0x200000, 0x210000, 0x300000
    command, endpoint, state = message + 0x14, 2, 1
    record = manager + endpoint * 0x1130
    bus.put(manager, bytes([0xAA]) * 0x5000)
    bus.put(stack, bytes([0xA5]) * 0x5000)
    bus.put(manager, struct.pack('<Q', 0xD4508))
    bus.put(0xD45A0, read_va(raw, macho(raw)['segments'], 0xD45A0, 8))
    bus.put(0xD9CB0, struct.pack('<Q', 0x4F5A7B6C89102132))
    bus.put(manager + 8, struct.pack('<I', 0))
    bus.put(record + state * 4 + 0x135C, struct.pack('<I', 7))
    bus.put(record + state * 0x2C + 0x1384, struct.pack('<I', 9))
    bus.put(manager + endpoint * 8 + 0x280, struct.pack('<Q', 0x220000))
    bus.put(manager + endpoint * 8 + 0x2A0, struct.pack('<Q', 0x230000))
    bus.put(manager + 6 * 8 + 0x1DC, struct.pack('<I', 11))
    bus.put(manager + 6 * 8 + 0x1E0, struct.pack('<I', 13))
    # Only explicitly supplied packet fields are mapped. In particular, no
    # buffer-array pointers or absent command bytes acquire an implicit zero.
    packet = [(message, '<Q', 0x04000044), (message + 0x10, '<I', 6),
        (command + 0x10, '<I', endpoint), (command + 0x14, '<I', 0x11223344),
        (command + 0x18, '<I', 0), (command + 0x3C, '<I', 0)]
    for address, fmt, value in packet:
        bus.put(address, struct.pack(fmt, value))
    frame = abi.Frame()
    frame.x[:] = [0x100 + n for n in range(31)]
    frame.pc, frame.sp, frame.x[30] = 0x1A554, stack + 0x5000, 0x400100
    frame.x[0], frame.x[1], frame.x[2] = manager, endpoint, state
    frame_address = ctypes.addressof(frame)
    pre_stop = handler_adapter.run(bus, arch, frame, artifact_root=artifact_root,
        map_directory=producer_directory, boundary=0x400100)
    assert frame.error == 0 and frame.pc == 0x400100, pre_stop
    marker = len(bus.accesses)
    frame.pc, frame.x[0], frame.x[1], frame.x[30] = 0x25B90, manager, message, 0x400000
    stop = adapter.run(bus, arch, frame, artifact_root=artifact_root,
                       map_directory=map_directory, boundary=0x400000)
    assert ctypes.addressof(frame) == frame_address
    assert frame.error == 2 and frame.pc == 0x1A488, (stop, hex(frame.pc), frame.error)
    assert frame.x[0] == manager and frame.x[30] == 0x19824
    assert bus.before_clear == bytes([0xA5]) * 0x400
    assert bus.after_clear == bytes(0x400)
    expected = bytearray(0x400)
    expected[:8] = read_va(raw, macho(raw)['segments'], 0xB02C0, 8)
    struct.pack_into('<I', expected, 8, 0xD4)
    struct.pack_into('<I', expected, 0x20, 0x5A5AF0F0)
    struct.pack_into('<II', expected, 0x2C, 0x11223344, 0)
    final = bytes(bus.bytes[bus.buffer + n] for n in range(0x400))
    assert final == expected
    assert arch.events and all(int(e['address'], 16) % 64 == 0 for e in arch.events)
    accesses = bus.accesses[marker:]
    assert ('r', 0x194EC, command + 0x3C, 4, '00000000') in accesses
    assert ('r', 0x19504, command + 0x14, 8, '4433221100000000') in accesses
    assert not any(a[0] == 'r' and a[2] == command + 0x2C for a in accesses)
    assembly = [a for a in accesses if 0x194E8 <= a[1] < 0x19520]
    report = dict(status='PASS', cases=1, entry='0x25b90', same_frame_and_bus=True,
        packet_fields=[dict(address=hex(a), format=f, value=hex(v)) for a, f, v in packet],
        input_provenance='Explicit external type4 packet; state1 from accepted writer with explicit parameter; non-null ring pointers supplied, not dereferenced before stop; DC ZVA granule64 is fixture architecture input',
        initialized_buffer=dict(address=hex(bus.buffer), length=0x400,
            before='a5 repeated 0x400', after_target_clear='all zero',
            observation_pc='0x194e8', final_hex=final.hex()),
        assembly_accesses=assembly, zero_block_architecture_inputs=arch.events,
        stop=dict(pc=hex(frame.pc), error=int(frame.error), lr=hex(frame.x[30]),
            x0=hex(frame.x[0]), defined_ABI='X0=manager; next W0 is compared with 0xffff and its low16 stored on success'),
        all_new_path_accesses=accesses,
        remaining='Service 1a488 and subsequent ring submission; message arrival, manager/vptr allocation and actual transition to state1 remain external runtime inputs.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', cases=1, cleared_bytes=0x400,
        next_pc=hex(frame.pc), x0=hex(frame.x[0]), dc_zva_events=len(arch.events))))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--producer-directory', required=True, type=Path)
    p.add_argument('--map-directory', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    check(a.payload, a.artifact_root, a.producer_directory, a.map_directory, a.output)
