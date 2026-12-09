"""Continue constructor through actual restore parsing to the first PACIA."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('txm_log_fixtures', HERE.parent / 'txm_log/check.py')
log = importlib.util.module_from_spec(spec)
spec.loader.exec_module(log)
from discover import B, target, read_va


def run(args):
    raw, parsed = target(args.payload)
    abi = log.adapter.load_abi(args.artifact_root)
    bus, frame = log.bus_and_frame(raw, parsed, abi, completed=7)
    chosen = log.node([('name', b'chosen\0'),
                       ('research-enabled', struct.pack('<I', 1)),
                       ('amfi-only-platform-code', struct.pack('<I', 1))])
    tree = log.node([('name', b'device-tree\0'), ('model', b'iPad16,3\0')], [chosen])
    bus.put(log.DT, tree + bytes(32))
    bus.put(B + 0x10458, struct.pack('<QQB', log.DT, len(tree), 1))
    bus.put(log.BOOTARGS, bytes(32))
    bus.put(B + 0x10670, struct.pack('<Q', log.BOOTARGS))
    frame.pc = B + 0x1b214
    result = log.adapter.run(bus, log.SerialLogArch(log.PAC(), bus), frame, log.RETURN,
                             artifact_root=args.artifact_root,
                             map_directory=args.context_map,
                             extra_maps=(args.directory / 'map', args.log_map, args.constructor_map))
    policy = bus.read(B + 0x10550, 64)
    report = dict(result=result, pc=hex(frame.pc),
                  registers=[hex(x) for x in frame.x],
                  policy=policy.hex(), state=bus.read(B + 0x10428, 0x261).hex(),
                  slots=log.slots(bus, 2), accesses=bus.accesses,
                  provenance='Explicit root/chosen DT, log backing and empty bootargs pointer; all constructor/log/restore operations are target words. PACIA key/result is absent and stops before pointer store.')
    args.directory.mkdir(parents=True, exist_ok=True)
    (args.directory / 'checks.json').write_text(json.dumps(report, indent=2))
    assert not result['returned'] and frame.pc == B + 0x1b378, result
    assert frame.x[16] == B + 0x1b1c8 and frame.x[17] == 0xa51f
    expected = bytearray(read_va(raw, parsed, B + 0x10ad8, 64))
    expected[4] = 1
    assert policy == bytes(expected)
    assert bus.read(B + 0x10590, 8) == struct.pack('<Q', B + 0x10550)
    assert bus.read(B + 0x105a0, 8) == struct.pack('<Q', B + 0x10470)
    assert bus.read(B + 0x1042b, 1) == b'\1'
    assert report['slots'] == ['TXM [Log]: resolved device type identity: 2',
                               'TXM [Log]: platform code only policy: 1']
    report['status'] = 'PASS'
    (args.directory / 'checks.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(dict(status='PASS', next_pc=hex(frame.pc), policy_bytes=len(policy), pacia_target=hex(frame.x[16]), modifier=hex(frame.x[17]))))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--context-map', type=Path, required=True)
    parser.add_argument('--constructor-map', type=Path, required=True)
    parser.add_argument('--log-map', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    run(parser.parse_args())
