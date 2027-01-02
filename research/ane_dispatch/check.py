"""One new case entering the real message caller, never a switch case block."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from check_handler import Memory, NoArchitecture
from ipc_buffer_validation import read_va
import handler_adapter
import adapter


def check(payload, artifact_root, producer_directory, map_directory, output):
    raw = payload.read_bytes()
    bus = Memory(raw)
    abi = handler_adapter.load_abi(artifact_root)
    manager, message, stack = 0x200000, 0x210000, 0x300000
    endpoint, state = 2, 2
    command = message + 0x14
    record = manager + endpoint * 0x1130
    bus.put(manager, bytes([0xAA]) * 0x5000)
    bus.put(stack, bytes(0x5000))
    bus.put(manager, struct.pack('<Q', 0xD4508))
    bus.put(0xD45A0, read_va(raw, macho(raw)['segments'], 0xD45A0, 8))
    bus.put(0xD9CB0, struct.pack('<Q', 0x4F5A7B6C89102132))
    bus.put(manager + 8, struct.pack('<I', 0))
    bus.put(record + state * 4 + 0x135C, struct.pack('<I', 7))
    bus.put(record + state * 0x2C + 0x1384, struct.pack('<I', 9))
    bus.put(manager + endpoint * 8 + 0x280, struct.pack('<Q', 0))
    bus.put(manager + endpoint * 8 + 0x2A0, struct.pack('<Q', 0))
    bus.put(manager + 6 * 8 + 0x1DC, struct.pack('<I', 11))
    bus.put(manager + 6 * 8 + 0x1E0, struct.pack('<I', 13))
    bus.put(message, bytes(0x30))
    bus.put(message, struct.pack('<Q', 0x04000020))
    bus.put(message + 0x10, struct.pack('<I', 6))
    bus.put(command + 0x10, struct.pack('<I', endpoint))
    bus.put(command + 0x18, struct.pack('<I', 0))
    frame = abi.Frame()
    frame.x[:] = [0x100 + n for n in range(31)]
    frame.pc, frame.sp, frame.x[30] = 0x1A554, stack + 0x5000, 0x400100
    frame.x[0], frame.x[1], frame.x[2] = manager, endpoint, state
    address = ctypes.addressof(frame)
    # Accepted producer is a dependency for this new path, not an old case run.
    pre_stop = handler_adapter.run(bus, NoArchitecture(), frame,
        artifact_root=artifact_root, map_directory=producer_directory, boundary=0x400100)
    assert frame.error == 0 and frame.pc == 0x400100, pre_stop
    state_producer_writes = [x for x in bus.accesses if x[0] == 'w' and x[1] == 0x1A578]
    marker = len(bus.accesses)
    frame.pc, frame.x[0], frame.x[1], frame.x[30] = adapter.CALLER_ENTRY, manager, message, 0x400000
    # No X1=6, X3=command or PC=case6 assignment. The actual caller and switch
    # produce those values, and target BL/BLR execute in the combined C map.
    stop = adapter.run(bus, NoArchitecture(), frame, artifact_root=artifact_root,
                       map_directory=map_directory, boundary=0x400000)
    assert ctypes.addressof(frame) == address
    assert frame.error == 2 and frame.pc == 0x935B4, (stop, frame.pc, frame.error)
    assert frame.x[19] == manager and frame.x[20] == command and frame.x[24] == 1
    def u32(addr):
        return int.from_bytes(bytes(bus.bytes[addr + n] for n in range(4)), 'little')
    def u64(addr):
        return int.from_bytes(bytes(bus.bytes[addr + n] for n in range(8)), 'little')
    assert u32(manager + 6 * 8 + 0x1DC) == 12
    assert u32(manager + 6 * 8 + 0x1E0) == 13
    assert u32(record + state * 0x2C + 0x1384) == 10
    # Nested target LR stack saves prove both actual calls occurred.
    assert u64(stack + 0x4FB8) == 0x25C94
    assert u64(stack + 0x4F78) == 0x17334
    accesses = bus.accesses[marker:]
    index_read = next(a for a in accesses if a[0] == 'r' and a[1] == 0x25C7C)
    vtable_read = next(a for a in accesses if a[0] == 'r' and a[1] == 0x25C8C)
    switch_read = next(a for a in accesses if a[0] == 'r' and a[1] == 0x1722C)
    assert index_read == ('r', 0x25C7C, message + 0x10, 4, '06000000')
    assert vtable_read == ('r', 0x25C8C, 0xD45A0, 8, 'e471010000000000')
    assert switch_read == ('r', 0x1722C, 0x174A8, 4, 'fc000000')
    assert accesses.index(index_read) < accesses.index(vtable_read) < accesses.index(switch_read)
    selected = [a for a in accesses if a[1] in (0x25BA8, 0x25C7C, 0x25C8C,
        0x17208, 0x17210, 0x1722C, 0x19224, 0x19230, 0x19244, 0x19284)]
    report = dict(status='PASS', cases=1, entry='0x25b90', same_frame_and_bus=True,
        protocol_input=dict(manager=hex(manager), message=hex(message),
            raw_header='0x04000020', dispatch_index_field=hex(message + 0x10),
            dispatch_index=6, command=hex(command),
            provenance='Explicit external message envelope fixture and caller-owned manager; actual target vtable slot bytes'),
        produced_dispatch_ABI=dict(x0=hex(manager), x1=6, x2='0x1c', x3=0, x4=hex(command),
                                  evidence='Actual caller instructions and ordered loads; no register injection at dispatch entry'),
        state_provenance=dict(value=2, producer_parameter='Explicit newState=2, target writer dependency',
                              target_writes=state_producer_writes),
        selected_case=dict(index=6, table_address='0x174a8', delta='0xfc',
                           branch_target='0x17324', handler_call='0x17330'),
        nested_call_saved_LR=dict(dispatch='0x25c94', handler='0x17334'),
        dispatch_entry_counter=dict(before=11, after=12),
        dispatch_exit_counter=dict(before=13, after=13, reason='Not reached before handler external service'),
        stop=dict(pc=hex(frame.pc), error=int(frame.error), sp=hex(frame.sp),
            x0=hex(frame.x[0]), x1=hex(frame.x[1]), x2=hex(frame.x[2]), ring_mode=int(frame.x[24])),
        selected_accesses=selected, all_new_path_accesses=accesses,
        remaining='External message arrival/storage; manager allocation and runtime vptr attachment; ring objects; actual transition to state2; service 935b4.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', cases=1, entry='0x25b90',
        selected_case=6, stop=hex(frame.pc), same_frame_and_bus=True)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--producer-directory', required=True, type=Path)
    p.add_argument('--map-directory', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    check(a.payload, a.artifact_root, a.producer_directory, a.map_directory, a.output)
