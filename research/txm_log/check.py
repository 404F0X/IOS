"""New end-to-end cases for actual TXM log writes and input publication."""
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
sys.path.insert(0, str(HERE))
from serial_log import serial_bus, SerialLogArch

LOG, LOG_SIZE = 0x70000, 0x8000
BOOT, DT, BOOTARGS = 0x60000, 0x50000, 0x62000


class PAC(FixturePAC):
    def operation(self, pc, word, left, right):
        if word == 0xd50323ff:
            return left
        return super().operation(pc, word, left, right)


def node(properties, children=()):
    result = bytearray(struct.pack('<II', len(properties), len(children)))
    for name, value in properties:
        result += name.encode().ljust(32, b'\0') + struct.pack('<I', len(value)) + value
        result += bytes((-len(value)) % 4)
    return bytes(result) + b''.join(children)


def bus_and_frame(raw, parsed, abi, *, tickets=0, completed=0, log_size=LOG_SIZE):
    bus = serial_bus(Bus)(raw, parsed, completion_contract='serial-synchronous')
    bus.put(LOG, bytes([0xa5]) * LOG_SIZE)
    bus.put(B + 0x10440, struct.pack('<QQ', LOG, log_size))
    bus.put(B + 0x5c364, struct.pack('<II', tickets, completed))
    frame = abi.Frame()
    frame.x[:] = [0x300 + k for k in range(31)]
    frame.sp, frame.x[30] = STACK, RETURN
    return bus, frame


def slots(bus, count, first=0):
    result = []
    for index in range(count):
        data = bus.read(LOG + ((first + index) & 255) * 128, 128)
        result.append(data.split(b'\0')[0].decode('ascii'))
    return result


def run(args):
    raw, parsed = target(args.payload)
    abi = adapter.load_abi(args.artifact_root)
    cases = {}
    for name in ('constructor-logging', 'publishers-connected', 'u32-counter-wrap', 'short-log-buffer'):
        bus, frame = bus_and_frame(raw, parsed, abi,
                                   tickets=0xffffffff if name == 'u32-counter-wrap' else 0,
                                   completed=0xffffffff if name == 'u32-counter-wrap' else 7,
                                   log_size=64 if name == 'short-log-buffer' else LOG_SIZE)
        if name == 'constructor-logging':
            chosen = node([('name', b'chosen\0'), ('research-enabled', struct.pack('<I', 1))])
            tree = node([('name', b'device-tree\0'), ('model', b'iPad16,3\0')], [chosen])
            bus.put(DT, tree + bytes(32))
            bus.put(B + 0x10458, struct.pack('<QQB', DT, len(tree), 1))
            frame.pc = B + 0x1b214
        elif name == 'publishers-connected':
            boot = bytearray(0x60)
            struct.pack_into('<QQ', boot, 0x10, DT, 0x10c)
            struct.pack_into('<Q', boot, 0x58, BOOTARGS)
            bus.put(BOOT, boot)
            bus.put(BOOTARGS, b'\0')
            bus.put(B + 0x10458, bytes(17))
            bus.put(B + 0x10670, bytes(8))
            frame.x[0], frame.x[19], frame.x[30] = BOOT, BOOT, B + 0x207e8
            frame.pc = B + 0x20d74
        else:
            bus.put(STACK, struct.pack('<Q', 2))
            frame.x[0], frame.pc = B + 0x82f5, B + 0x1ccf8
        result = adapter.run(bus, SerialLogArch(PAC(), bus), frame, RETURN,
                             artifact_root=args.artifact_root,
                             map_directory=args.context_map,
                             extra_maps=(args.directory / 'map', args.constructor_map))
        tickets, complete = struct.unpack('<II', bus.read(B + 0x5c364, 8))
        report = dict(result=result, pc=hex(frame.pc), sp=hex(frame.sp),
                      registers=[hex(x) for x in frame.x],
                      tickets=tickets, complete=complete,
                      atomic_events=bus.atomic_events, writes=bus.completed_writes,
                      accesses=bus.accesses)
        cases[name] = report
        (args.directory / 'checks.json').write_text(json.dumps(dict(cases=cases), indent=2))
        if name == 'constructor-logging':
            assert frame.pc == B + 0x18470 and not result['returned'], result
            assert bus.read(B + 0x104b8, 1) == b'\1' and bus.read(B + 0x1042d, 1) == b'\2'
            report['slots'] = slots(bus, 2)
            assert report['slots'] == ['TXM [Log]: resolved device type identity: 2',
                                       'TXM [Log]: unable to find amfi-only-platform-code property in /chosen']
            assert (tickets, complete) == (2, 9)
        elif name == 'publishers-connected':
            assert frame.pc == B + 0x207f0 and not result['returned'], result
            assert bus.read(B + 0x10458, 17) == struct.pack('<QQB', DT, 0x10c, 1)
            assert bus.read(B + 0x10670, 8) == struct.pack('<Q', BOOTARGS)
            report['slots'] = slots(bus, 1)
            assert report['slots'] == ['TXM [Log]: setup device tree range']
            assert (tickets, complete) == (1, 8) and frame.sp == STACK
        elif name == 'u32-counter-wrap':
            assert result['returned'] and frame.sp == STACK, result
            report['slots'] = slots(bus, 1, 255)
            assert report['slots'] == ['TXM [Log]: resolved device type identity: 2']
            assert (tickets, complete) == (0, 0)
            assert [e['old'] for e in bus.atomic_events] == [0xffffffff, 0xffffffff]
        else:
            assert frame.pc == B + 0x20cec and frame.x[0] == 0x19, result
            assert (tickets, complete) == (1, 7)
            assert bus.read(LOG, 128) == bytes([0xa5]) * 128
            assert [e['order'] for e in bus.atomic_events] == ['relaxed']
        if name != 'short-log-buffer':
            log_count = 2 if name == 'constructor-logging' else 1
            assert [e['order'] for e in bus.atomic_events] == ['relaxed', 'release'] * log_count
            for event in bus.atomic_events:
                if event['order'] == 'release':
                    prefix = bus.completed_writes[:event['prior_completed_write_calls']]
                    assert any(LOG <= w['address'] < LOG + LOG_SIZE for w in prefix)
        report['status'] = 'PASS'
    output = dict(cases=cases, provenance={
        'target_uuid': parsed['uuid'], 'logger': 'actual target formatter and log writes',
        'log_memory': 'explicit 32KiB backing at70000 and target globals10440/10448',
        'order': 'explicit serial-synchronous single-backing schedule; target u32 RMW, no cross-domain propagation',
        'boot_inputs': 'explicit DT or handoff fixture; connected case executes DT publisher -> logger -> actual caller -> bootargs publisher',
        'PAC': 'identity PACIBSP/AUTIBSP/RETAB fixture'})
    (args.directory / 'checks.json').write_text(json.dumps(output, indent=2))
    print(json.dumps({name: report['status'] for name, report in cases.items()}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--context-map', type=Path, required=True)
    parser.add_argument('--constructor-map', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    run(parser.parse_args())
