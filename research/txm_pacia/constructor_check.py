"""Execute constructor, explicit experimental PACIA, UDID and DER together."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from provider import PACIAArch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('txm_log_fixtures', HERE.parent / 'txm_log/check.py')
log = importlib.util.module_from_spec(spec)
spec.loader.exec_module(log)
from discover import B, target

# These are public synthetic inputs, not recovered Apple keys or measurements.
LAB_CONFIG = dict(algorithm='qarma5', key_lo=0x0123456789abcdef,
                  key_hi=0xfedcba9876543210, va_bits=48, tbi=False,
                  version='base', el=1, enia=True, el2_enabled=True,
                  hcr_api=True, el3_present=True, scr_api=True)


def run(args):
    raw, parsed = target(args.payload)
    abi = log.adapter.load_abi(args.artifact_root)
    bus, frame = log.bus_and_frame(raw, parsed, abi, completed=7)
    chosen = log.node([('name', b'chosen\0'),
                       ('research-enabled', struct.pack('<I', 1)),
                       ('amfi-only-platform-code', struct.pack('<I', 1)),
                       ('chip-id', struct.pack('<I', 0x8132)),
                       ('unique-chip-id', struct.pack('<Q', 0x0123456789abcdef))])
    product = log.node([('name', b'product\0'), ('udid-version', struct.pack('<I', 2))])
    tree = log.node([('name', b'device-tree\0'), ('model', b'iPad16,3\0')], [chosen, product])
    bus.put(log.DT, tree + bytes(32))
    bus.put(B + 0x10458, struct.pack('<QQB', log.DT, len(tree), 1))
    bus.put(log.BOOTARGS, bytes(32))
    bus.put(B + 0x10670, struct.pack('<Q', log.BOOTARGS))
    frame.pc = B + 0x1b214
    pac = PACIAArch(log.PAC(), bus, config=LAB_CONFIG)
    result = log.adapter.run(bus, log.SerialLogArch(pac, bus), frame, log.RETURN,
                             artifact_root=args.artifact_root,
                             map_directory=args.context_map,
                             extra_maps=(args.directory / 'map', args.restore_map,
                                         args.log_map, args.constructor_map))
    udid = bus.read(B + 0x105b8, 32)
    output = bus.read(B + 0x10620, 64)
    report = dict(result=result, pc=hex(frame.pc), sp=hex(frame.sp),
                  frame=bytes(frame).hex(), udid_hex=udid.hex(),
                  output=output.hex(), pacia=pac.events,
                  slots=log.slots(bus, 3), accesses=bus.accesses,
                  provenance=dict(pac='explicit public laboratory QARMA5/base/VA48/TBIoff key and enabled untrapped EL1 configuration; actual M4 configuration unknown',
                                  stack_pac='identity PACIBSP/AUTIBSP/RETAB fixture',
                                  inputs='explicit DT model, flags, chip-id and synthetic ECID; explicit log backing and empty bootargs',
                                  execution='all constructor, UDID, formatter, DER caller/parser/evaluator and pointer stores use bound target words'))
    args.directory.mkdir(parents=True, exist_ok=True)
    (args.directory / 'checks.json').write_text(json.dumps(report, indent=2))
    assert result['returned'] and frame.pc == log.RETURN and frame.sp == log.STACK, result
    assert udid == b'00008132-0123456789ABCDEF\0'.ljust(32, b'\0'), udid
    assert len(pac.events) == 9, pac.events
    destinations = (0x10598, 0x105a8, 0x105d8, 0x105e0, 0x105f0,
                    0x105f8, 0x10600, 0x10608, 0x10610)
    for event, offset in zip(pac.events, destinations):
        assert bus.read(B + offset, 8) == struct.pack('<Q', event['result'])
        assert event['result'] & ((1 << 48) - 1) == event['pointer'] & ((1 << 48) - 1)
        assert any(a[:3] == ['w', hex(event['pc'] + 4), hex(B + offset)] and
                   bytes.fromhex(a[3])[:8] == struct.pack('<Q', event['result'])
                   for a in bus.accesses)
    assert int.from_bytes(output[:8], 'little') == B + 0x10470
    assert any(h['module'] == 'integration-r1' for h in result['handoffs'])
    assert any(h['module'] == 'txm-entitlements-evaluator-r174' for h in result['handoffs'])
    assert report['slots'] == ['TXM [Log]: resolved device type identity: 2',
                               'TXM [Log]: platform code only policy: 1',
                               'TXM [Log]: successfully queried the UDID from the device tree']
    report['status'] = 'PASS'
    (args.directory / 'checks.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(dict(status='PASS', returned=True, pacia_stores=len(pac.events),
                          udid=udid.split(b'\0')[0].decode(), der_owner=hex(B + 0x10470),
                          scope='explicit experimental PAC configuration')))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--context-map', type=Path, required=True)
    parser.add_argument('--constructor-map', type=Path, required=True)
    parser.add_argument('--log-map', type=Path, required=True)
    parser.add_argument('--restore-map', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    run(parser.parse_args())
