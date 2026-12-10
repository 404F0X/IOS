"""Exercise actual boot-input publishers without injecting logger returns."""
import argparse
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_context'))
import adapter
from check import Bus, FixturePAC, RETURN, STACK
from discover import B, target

BOOT, DT, ARGS = 0x60000, 0x50000, 0x62000


class PublisherPAC(FixturePAC):
    def operation(self, pc, word, left, right):
        if word == 0xd50323ff:  # AUTIBSP; same explicit identity-key fixture
            return left
        return super().operation(pc, word, left, right)


def run(args):
    raw, parsed = target(args.payload)
    abi = adapter.load_abi(args.artifact_root)
    reports = {}
    for name in ('DT-context', 'misaligned-DT', 'bootargs-pointer'):
        bus = Bus(raw, parsed)
        boot = bytearray(0x60)
        dt = DT + (4 if name == 'misaligned-DT' else 0)
        struct.pack_into('<QQ', boot, 0x10, dt, 0x10c)
        struct.pack_into('<Q', boot, 0x58, ARGS)
        bus.put(BOOT, boot)
        bus.put(ARGS, b'\0')
        # Reset-state input; these globals are subsequently written only by
        # actual target instructions in the selected publisher.
        bus.put(B + 0x10458, bytes(17))
        bus.put(B + 0x10670, bytes(8))
        frame = abi.Frame()
        frame.x[:] = [0x300 + k for k in range(31)]
        frame.x[0], frame.x[30], frame.sp = BOOT, RETURN, STACK
        frame.pc = B + (0x18438 if name == 'bootargs-pointer' else 0x20d74)
        result = adapter.run(bus, PublisherPAC(), frame, RETURN,
                             artifact_root=args.artifact_root,
                             map_directory=args.context_map,
                             extra_maps=(args.directory / 'map',))
        context = bus.read(B + 0x10458, 17)
        bootargs = bus.read(B + 0x10670, 8)
        report = dict(result=result, pc=hex(frame.pc), sp=hex(frame.sp),
                      registers=[hex(x) for x in frame.x], context=context.hex(),
                      bootargs=bootargs.hex(), accesses=bus.accesses)
        reports[name] = report
        (args.directory / 'publisher-checks.json').write_text(json.dumps(reports, indent=2))
        if name == 'DT-context':
            assert not result['returned'] and frame.pc == B + 0x1cd24, result
            assert context == struct.pack('<QQB', DT, 0x10c, 1)
            assert frame.x[0] == B + 0x881f and frame.sp == STACK - 0x20
            # The alignment calculation validates a rounded span; stored
            # size comes from the original boot+18 value, not the rounded one.
        elif name == 'misaligned-DT':
            assert not result['returned'] and frame.pc == B + 0x20bdc, result
            assert frame.x[0] == 0xc0 and frame.x[1] == 0 and context == bytes(17)
        else:
            assert result['returned'] and frame.pc == RETURN and frame.sp == STACK, result
            assert bootargs == struct.pack('<Q', ARGS)
        report['status'] = 'PASS'
    output = dict(cases=reports, provenance={
        'boot_object': 'explicit 60-byte handoff fixture; +10 DT base, +18 DT length, +58 bootargs',
        'DT_contents': 'publisher validates base/span geometry, does not parse tree bytes',
        'reset_globals': 'explicit zero context/ready and bootargs globals',
        'PAC': 'explicit identity PACIBSP/AUTIBSP/RETAB; no actual key binding'},
        integration='publishers executed individually; DT publisher stops in real logger before returning to upstream 207e8; no logger return injected')
    (args.directory / 'publisher-checks.json').write_text(json.dumps(output, indent=2))
    print(json.dumps({name: row['status'] for name, row in reports.items()}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--context-map', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    run(parser.parse_args())
