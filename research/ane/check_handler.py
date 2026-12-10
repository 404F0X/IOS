"""Compare only the new endpoint state projection against target-word lifting."""
import argparse
import json
from pathlib import Path
import struct
from ane_inspect import macho
import handler_adapter
import send_buffer_state

MANAGER, COMMAND, STACK, RETURN = 0x200000, 0x210000, 0x300000, 0x400000


class Memory:
    """Finite synthetic runtime inputs plus read-only target __TEXT bytes."""
    def __init__(self, payload):
        self.payload = payload
        self.segments = macho(payload)['segments']
        self.bytes = {}
        self.code = {}
        self.pc = 0
        self.accesses = []

    def put(self, address, value):
        self.bytes.update((address + k, v) for k, v in enumerate(value))

    def read(self, address, width):
        self.failed_beat = (address, width)
        if all(address + k in self.bytes for k in range(width)):
            result = bytes(self.bytes[address + k] for k in range(width))
        else:
            text = next(s for s in self.segments if s['name'] == '__TEXT')
            start = int(text['vmaddr'], 16)
            if not start <= address or address + width > start + text['filesize']:
                self.accesses.append(('fault', self.pc, address, width))
                raise KeyError((self.pc, address, width))
            offset = text['fileoff'] + address - start
            result = self.payload[offset:offset + width]
        self.accesses.append(('r', self.pc, address, width, result.hex()))
        return result

    def write(self, address, value):
        self.failed_beat = (address, len(value))
        if not all(address + k in self.bytes for k in range(len(value))):
            raise KeyError((self.pc, address, len(value)))
        self.put(address, value)
        self.accesses.append(('w', self.pc, address, len(value), value.hex()))

    def emit(self, row):
        raise AssertionError(('unexpected architecture event', row))

    def atomic_end(self):
        pass

    def read32(self, pc, address):
        self.pc = pc
        return int.from_bytes(self.read(address, 4), 'little')

    def read64(self, pc, address):
        self.pc = pc
        return int.from_bytes(self.read(address, 8), 'little')

    def write32(self, pc, address, value):
        self.pc = pc
        self.write(address, struct.pack('<I', value))


class NoArchitecture:
    def operation(self, *args):
        raise KeyError('no ANE architecture values installed')


def check(payload_path, artifact_root, directory):
    payload = payload_path.read_bytes()
    abi = handler_adapter.load_abi(artifact_root)
    results = {}
    cases = [('active-rings', 1, 7, 0x220000, 0x230000),
             ('state-two-null-rings-wrap', 2, 0xffffffff, 0, 0),
             ('idle-assertion', 0, 7, None, None),
             ('missing-output-input', 1, 7, 0x220000, None)]
    for name, state, counter_value, ring_in, ring_out in cases:
        def fixture():
            memory = Memory(payload)
            memory.put(STACK, bytes(0x5000))
            memory.put(0xd9cb0, struct.pack('<Q', 0x4f5a7b6c89102132))
            memory.put(MANAGER + 8, struct.pack('<I', 0))
            memory.put(COMMAND + 0x10, struct.pack('<I', 2))
            memory.put(COMMAND + 0x18, struct.pack('<I', 0))
            record = MANAGER + 2 * 0x1130
            memory.put(record + 0x2c0, struct.pack('<I', state))
            count_address = record + state * 0x2c + 0x1384
            memory.put(count_address, struct.pack('<I', counter_value))
            if ring_in is not None:
                memory.put(MANAGER + 2 * 8 + 0x280, struct.pack('<Q', ring_in))
            if ring_out is not None:
                memory.put(MANAGER + 2 * 8 + 0x2a0, struct.pack('<Q', ring_out))
            return memory, count_address
        projected, counter_address = fixture()
        native, _ = fixture()
        fault = None
        try:
            boundary = send_buffer_state.run(MANAGER, COMMAND, projected.read32, projected.read64, projected.write32)
        except KeyError as exc:
            fault = exc.args
            boundary = None
        frame = abi.Frame()
        frame.x[:] = [0x100 + k for k in range(31)]
        frame.x[0], frame.x[3], frame.x[30] = MANAGER, COMMAND, RETURN
        frame.sp = STACK + 0x5000
        frame.pc = handler_adapter.ENTRY
        stop = handler_adapter.run(native, NoArchitecture(), frame, artifact_root=artifact_root, map_directory=directory, boundary=RETURN)
        # Compare every projected read/write/fault, including their exact PCs.
        actual = [a for a in native.accesses if 0x19224 <= a[1] <= 0x194d4 and a[2] >= MANAGER and a[2] < STACK]
        assert projected.accesses == actual, (name, projected.accesses, actual)
        assert bytes(native.bytes[counter_address + k] for k in range(4)) == bytes(projected.bytes[counter_address + k] for k in range(4))
        if fault:
            assert frame.error == 1 and frame.pc == 0x193dc and frame.detail == MANAGER + 16 + 0x2a0
        else:
            assert frame.error == 2 and frame.pc == boundary.pc, (name, stop, frame.pc, boundary)
            if boundary.ring_mode is not None:
                assert frame.x[24] == boundary.ring_mode
                assert (frame.x[0], frame.x[1], frame.x[2]) == (frame.sp + 0x20, 0, 0x400)
        results[name] = dict(status='PASS', boundary=vars(boundary) if boundary else None, fault=fault, native_stop=stop, pc=hex(frame.pc), sp=hex(frame.sp), lr=hex(frame.x[30]), nzcv_low_nibble=int(frame.nzcv), counter=int.from_bytes(bytes(native.bytes[counter_address + k] for k in range(4)), 'little'), accesses=actual)
    report = dict(cases=results, input_provenance='explicit synthetic manager/command/canary/stack; static target __TEXT constants', reference='676 original target instructions lifted through existing R77 runtime', limits='finite sequential cases; no hardware execution; external callees stop')
    (directory / 'checks.json').write_text(json.dumps(report, indent=2))
    print(json.dumps({name: result['status'] for name, result in results.items()}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    args = parser.parse_args()
    check(args.payload, args.artifact_root, args.directory)
