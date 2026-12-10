"""Bounded target-byte evidence for AP SET2 and the firmware's real conversion."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'avd'))
import locate

FW_WINDOWS = ((0x3E280, 0x3E350), (0x3EB44, 0x3EB80),
              (0x4063C, 0x40800), (0x2C128, 0x2C1D4),
              (0x1A72C, 0x1A884))
AP_WINDOWS = ((0xFFFFFE0008F05FC0, 0xFFFFFE0008F05FE8),)


def evidence(payload, kernel):
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    kr = kernel.read_bytes()
    entry = next(e for e in locate.macho(kr)['entries']
                 if e['id'] == 'com.apple.driver.AppleH16ANEInterface')
    ki = locate.macho(kr, entry['file_offset'])
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def window(start, end, ap=False):
        if ap:
            off = locate.map_va(ki, start, end - start)
            data = kr[off:off + end - start]
        else:
            off = start + 0x4000
            data = read_va(raw, parsed['segments'], start, end - start)
        words = list(cs.disasm(data, start))
        assert len(words) * 4 == len(data)
        return dict(entry=hex(start), end=hex(end), file_offset=hex(off), raw=data.hex(),
                    words=[[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in words])

    table = read_va(raw, parsed['segments'], 0x4245C, 0x211 * 4)
    set2 = 0x3E340 + struct.unpack_from('<i', table, 0x2A * 4)[0]
    mapper = struct.unpack('<Q', read_va(raw, parsed['segments'], 0xD4D80, 8))[0]
    assert (set2, mapper) == (0x3EB44, 0x2C128)
    return dict(uuid=parsed['uuid'], firmware=[window(a, b) for a, b in FW_WINDOWS],
                ap=[window(a, b, True) for a, b in AP_WINDOWS],
                mapping_constructor=window(0x2B844, 0x2B86C),
                barrier=window(0x24570, 0x24648), queue_method=window(0x23DEC, 0x23F38),
                set2_call=window(0x40770, 0x407C8),
                switch=dict(index='uint16[packet+4]', table='0x4245c', base='0x3e340',
                            raw=table.hex(), opcode='0x2a', destination=hex(set2)),
                mapper=dict(vtable='0xd4d58', slot='0x28', target=hex(mapper),
                            object_source='uint64[0x508718]',
                            aperture='object+60 base, +68 span, +70 displacement',
                            fast_path='if base <= PA < base+span: return PA-displacement',
                            slow_path='0x2c188 ->0x2bb80; not provided by this case'),
                set2_fields={'0x4': 'opcode:u16', '0x8': 'endpoint:u32',
                             '0xc': 'read physical address:u64 unaligned',
                             '0x14': 'read size:u32', '0x18': 'write physical address:u64',
                             '0x20': 'write size:u32', '0x24': 'doorbell address:u64 unaligned',
                             '0x2c': 'doorbell value:u32'},
                conversion=dict(entry='0x1a72c', caller='0x407c4',
                                packet_header='0x0400004c | ((manager_sequence<<8)&0xffff00)',
                                dispatch='2 at message+0x10', command='message+0x14',
                                note='SET2 is an outer controller opcode. Target 1a72c builds the longer internal dispatch2 command after physical mapping and an IPC barrier.'),
                boundary=dict(before_conversion='0x40780 -> vtable[manager]+0xb8 =0x24570',
                              converter_send='0x1a7f4 -> vtable[manager]+0x58 =0x23dec',
                              missing='Actual AP endpoint packet bytes, mapper aperture and IPC manager/queue runtime state. Transport and barrier completion are not substituted.'))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--kernel', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    result = evidence(a.payload, a.kernel)
    a.output.mkdir(parents=True, exist_ok=True)
    (a.output / 'discovery.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(set2_target='0x3eb44', conversion='0x407c4 ->0x1a72c', mapper='0x2c128')))
