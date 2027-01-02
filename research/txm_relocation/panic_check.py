"""Resume the saved real pre-auth Frame through actual fatal formatting to SVC."""
import argparse
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location('txm_relocation_cases', Path(__file__).with_name('check.py'))
relocation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relocation)


def run(args):
    raw, parsed = relocation.target(args.payload)
    abi = relocation.log.adapter.load_abi(args.artifact_root)
    saved = json.loads(args.checkpoint.read_text())
    bus, _, _, provider = relocation.fixtures.create(raw, parsed, abi, 'invalid-embedded-der')
    bus.memory = {int(row['address'], 16) + i: byte for row in saved['blocks']
                  for i, byte in enumerate(bytes.fromhex(row['bytes']))}
    bus.accesses, bus.completed_writes, bus.atomic_events = [], [], []
    frame = abi.Frame.from_buffer_copy(bytes.fromhex(saved['frame']))
    assert frame.pc == relocation.AUTH
    arch = relocation.RelocationArch(provider, bus, signing=relocation.PROFILE,
                                     authentication=relocation.PROFILE)
    result = relocation.log.adapter.run(bus, arch, frame, relocation.log.RETURN,
        artifact_root=args.artifact_root, map_directory=args.context_map,
        extra_maps=(args.map, args.udid_map, args.restore_map, args.log_map, args.constructor_map))
    text = bus.peek(int(frame.x[0]), 256).split(b'\0')[0]
    report = dict(result=result, pc=hex(frame.pc), frame=bytes(frame).hex(),
                  registers=[hex(x) for x in frame.x], sp=hex(frame.sp),
                  message=text.decode('ascii'), events=arch.events,
                  writes=bus.completed_writes, accesses=bus.accesses,
                  blocks=relocation.blocks(bus.memory),
                  scope='actual saved pre-auth checkpoint; actual callback, fatal formatting and panic call veneer; SVC exception delivery remains absent')
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / 'checks.json').write_text(json.dumps(report, indent=2))
    assert not result['returned'] and frame.pc == relocation.B + 0x5805c and frame.error == 3, result
    assert frame.x[16] == 0xfe00000000
    assert bus.peek(relocation.B + 0x5c360, 1) == b'\1'
    assert text == b'TXM [Panic]: [code: 0x000000F1 | 328000]', text
    assert arch.events[-1] == dict(kind='svc-pending', pc=int(frame.pc), message=int(frame.x[0]),
                                   call_number=0xfe00000000, exception_delivered=False)
    report['status'] = 'PASS'
    (args.output / 'checks.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(dict(status='PASS', new_cases=1, next_pc=hex(frame.pc),
                          call_number=hex(frame.x[16]), message=report['message'])))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--checkpoint', type=Path, required=True)
    parser.add_argument('--map', type=Path, required=True)
    parser.add_argument('--udid-map', type=Path, required=True)
    parser.add_argument('--restore-map', type=Path, required=True)
    parser.add_argument('--log-map', type=Path, required=True)
    parser.add_argument('--constructor-map', type=Path, required=True)
    parser.add_argument('--context-map', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
