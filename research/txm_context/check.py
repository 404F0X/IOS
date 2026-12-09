"""New wrapper cases using file-backed TXM constants and existing local maps."""
import argparse
import json
from pathlib import Path
import struct
import adapter
from discover import B, ENTRY, target, read_va

RETURN, STACK = 0x10000, 0x40000


class Bus:
    def __init__(self, raw, parsed):
        self.raw, self.parsed = raw, parsed
        self.memory = {}
        self.code = {}
        self.accesses = []
        self.failed_beat = (0,)
        self.pc = 0
        self.put(STACK - 0x4000, bytes(0x4000))

    def put(self, address, value):
        self.memory.update((address + k, byte) for k, byte in enumerate(value))

    def read(self, address, width):
        self.failed_beat = (address,)
        try:
            if all(address + k in self.memory for k in range(width)):
                result = bytes(self.memory[address + k] for k in range(width))
            else:
                result = bytes(self.memory[address + k] if address + k in self.memory else read_va(self.raw, self.parsed, address + k, 1)[0] for k in range(width))
        except KeyError:
            self.accesses.append(['fault', hex(self.pc), hex(address), width])
            raise
        self.accesses.append(['r', hex(self.pc), hex(address), result.hex()])
        return result

    def write(self, address, value):
        self.failed_beat = (address,)
        for k in range(len(value)):
            if address + k in self.memory:
                continue
            segment = next((s for s in self.parsed['segments'] if int(s['vmaddr'], 16) <= address + k < int(s['vmaddr'], 16) + s['filesize'] and s['initprot'] & 2), None)
            if segment is None:
                raise KeyError(('missing writable byte', address + k))
        self.put(address, value)
        self.accesses.append(['w', hex(self.pc), hex(address), value.hex()])

    def emit(self, event):
        self.accesses.append(['event', *event])
        return True

    def atomic_begin(self):
        raise AssertionError('no atomic operation expected')

    def atomic_end(self):
        pass


class FixturePAC:
    def operation(self, pc, word, left, right):
        if word in (0xd503237f, 0xd65f0fff):
            return left
        raise KeyError(('architecture input absent', pc, word))


def check(payload, artifact_root, directory):
    raw, parsed = target(payload)
    abi = adapter.load_abi(artifact_root)
    cases = {}
    for name, source, length, expected in [('embedded-constructor-policy', B + 0xc6c4, 0x12b, 0x40), ('null-der-clears-output', 0, 0x12b, 0x12c40)]:
        bus = Bus(raw, parsed)
        frame = abi.Frame()
        frame.x[:] = [0x300 + k for k in range(31)]
        frame.x[0], frame.x[1], frame.x[2], frame.x[3] = B + 0x10470, B + 0x10620, source, length
        frame.sp, frame.pc, frame.x[30] = STACK, ENTRY, RETURN
        result = adapter.run(bus, FixturePAC(), frame, RETURN, artifact_root=artifact_root, map_directory=directory / 'map')
        out = bus.read(B + 0x10620, 64)
        report = dict(result=result, returned=bool(result['returned']), pc=hex(frame.pc), status=hex(frame.x[0]), sp=hex(frame.sp), output=out.hex(), accesses=bus.accesses, frame=bytes(frame).hex())
        cases[name] = report
        # Save any unexpected precise boundary before reporting the mismatch.
        (directory / 'checks.json').write_text(json.dumps(dict(cases=cases), indent=2))
        assert result['returned'] and frame.x[0] == expected and frame.sp == STACK, (name, result, hex(frame.x[0]))
        if not source:
            assert out == bytes(64)
        else:
            assert any(h['module'] == 'integration-r1' for h in result['handoffs'])
            assert any(h['module'] == 'txm-entitlements-evaluator-r174' for h in result['handoffs'])
            assert int.from_bytes(out[:8], 'little') == B + 0x10470
        report['status_check'] = 'PASS'
    report = dict(cases=cases, provenance=dict(memory='file-backed raw target bytes plus guest writes; no automatic relocation or runtime mutation', policy='embedded target DER c6c4..c7ef', owner='raw image owner 10470', output='image-backed writable 10620', stack='explicit synthetic zero stack', pac='explicit identity fixture for PACIBSP/RETAB; no authentication claim'), limits='finite local TXM execution; no SPTM crossing or constructor/boot admission')
    (directory / 'checks.json').write_text(json.dumps(report, indent=2))
    print(json.dumps({name: row['status_check'] for name, row in cases.items()}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    args = parser.parse_args()
    check(args.payload, args.artifact_root, args.directory)
