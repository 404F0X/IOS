"""Start at the actual constructor; derive flags/type from explicit DT bytes."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'txm_context'))
import adapter
from check import Bus, FixturePAC, RETURN, STACK
from discover import B, target

ENTRY = B + 0x1b214
DT = 0x50000


def node(properties, children=()):
    result = bytearray(struct.pack('<II', len(properties), len(children)))
    for name, value in properties:
        key = name.encode('ascii')
        assert len(key) < 32
        result += key.ljust(32, b'\0') + struct.pack('<I', len(value)) + value
        result += bytes((-len(value)) % 4)
    return bytes(result) + b''.join(children)


def fixture(raw, parsed, artifact_root, *, ready=True, model=b'iPad16,3\0'):
    bus = Bus(raw, parsed)
    chosen = node([('name', b'chosen\0'),
                   ('research-enabled', struct.pack('<I', 1))])
    tree = node([('name', b'device-tree\0'), ('model', model)], [chosen])
    bus.put(DT, tree + bytes(32))  # explicit SIMD read padding, outside DT length
    bus.put(B + 0x10458, struct.pack('<QQ', DT, len(tree)))
    bus.put(B + 0x10468, bytes([int(ready)]))
    frame = adapter.load_abi(artifact_root).Frame()
    frame.x[:] = [0x300 + k for k in range(31)]
    frame.sp, frame.pc, frame.x[30] = STACK, ENTRY, RETURN
    return bus, frame, tree


def run(args):
    raw, parsed = target(args.payload)
    reports = {}
    definitions = [('chosen-and-ipad-model', True, b'iPad16,3\0', 0x1cd24),
                   ('unready-tree-target-fatal', False, b'iPad16,3\0', 0x20bdc),
                   ('unterminated-model-target-fatal', True, b'iPad16,3', 0x20cec)]
    for name, ready, model, boundary in definitions:
        bus, frame, tree = fixture(raw, parsed, args.artifact_root, ready=ready, model=model)
        result = adapter.run(bus, FixturePAC(), frame, RETURN,
                             artifact_root=args.artifact_root,
                             map_directory=args.context_map,
                             extra_maps=(args.directory / 'map',))
        report = dict(result=result, pc=hex(frame.pc), sp=hex(frame.sp),
                      registers=[hex(x) for x in frame.x],
                      tree_hex=tree.hex(), accesses=bus.accesses,
                      frame=bytes(frame).hex())
        reports[name] = report
        (args.directory / 'checks.json').write_text(json.dumps(reports, indent=2))
        assert not result['returned'] and frame.pc == B + boundary, (name, result)
        assert result['stop'] == 'unimplemented target PC', (name, result)
        if ready:
            assert bus.read(B + 0x104b8, 1) == b'\1'
        if boundary == 0x1cd24:
            assert bus.read(B + 0x1042d, 1) == b'\2'
            assert frame.x[0] == B + 0x82f5 and frame.x[1] == STACK - 0x30
            assert bus.read(frame.x[1], 8) == struct.pack('<Q', 2)
            assert frame.sp == STACK - 0x50
            # Every service used by this prefix is target code. No callback
            # supplies a DT lookup, property value, strcmp, or device type.
            starts = [int(h['entry'], 16) for h in result['handoffs']]
            assert starts[0] == ENTRY
        elif not ready:
            assert frame.x[0] == 0x11 and frame.x[1] == 0
        else:
            assert frame.x[0] == 0x19
        report['status'] = 'PASS'
    output = dict(cases=reports, provenance={
        'image': parsed['uuid'], 'DT': 'explicit bounded root/chosen flattened bytes',
        'published_context': 'explicit 10458={base,size} and ready byte10468; publisher not executed',
        'research': '/chosen research-enabled u32=1 fixture, read by target DT functions',
        'model': 'root model iPad16,3 fixture, classified by target strstr/strlen/strncmp',
        'stack': 'explicit zero stack',
        'PAC': 'identity PACIBSP/RETAB fixture; actual keys unknown'},
        next_boundary='1cd24 formatted logging implementation; no log return injected')
    (args.directory / 'checks.json').write_text(json.dumps(output, indent=2))
    print(json.dumps({name: row['status'] for name, row in reports.items()}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--context-map', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    ARGS = parser.parse_args()
    run(ARGS)
