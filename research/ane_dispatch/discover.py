"""Capture the bounded dispatch and its immediate type-4 message caller."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va

DISPATCH = (0x171E4, 0x17490)
CALLER = (0x25B90, 0x25D34)


def discover(payload, output):
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, 0)
    def window(start, end):
        data = read_va(raw, parsed['segments'], start, end - start)
        insns = list(cs.disasm(data, start))
        assert len(insns) * 4 == len(data)
        return dict(entry=hex(start), end=hex(end), bytes=data.hex(),
            instructions=[dict(pc=hex(i.address), word=i.bytes.hex(),
                mnemonic=i.mnemonic, operands=i.op_str) for i in insns])
    slot = read_va(raw, parsed['segments'], 0xD45A0, 8)
    assert struct.unpack('<Q', slot)[0] == DISPATCH[0]
    table_raw = read_va(raw, parsed['segments'], 0x17490, 44)
    table = struct.unpack('<11i', table_raw)
    assert 0x17228 + table[6] == 0x17324
    names = []
    for address in (0xB8E30, 0xB9307, 0xBA061, 0xB6843):
        text = read_va(raw, parsed['segments'], address, 100).split(b'\0')[0]
        names.append(dict(address=hex(address), text=text.decode()))
    report = dict(uuid=parsed['uuid'], dispatch=window(*DISPATCH),
        message_caller=window(*CALLER),
        vtable=dict(address_point='0xd4508', method_slot='0x98',
            slot_address='0xd45a0', raw=slot.hex(), target='0x171e4',
            runtime_binding='Actual object vptr must be provided; fixture attaches this target vtable explicitly'),
        switch=dict(address='0x17490', base='0x17228', raw=table_raw.hex(),
            targets=[hex(0x17228 + x) for x in table], case6='0x17324'),
        selected_caller_protocol=dict(entry='0x25b90', x0='manager/caller-owned object',
            x1='message pointer', type4_header='uint64(message+0) & 0xff000000 == 0x04000000',
            dispatch_x0='entry X0, preserved in X19', dispatch_x1='uint32(message+0x10)',
            dispatch_x2='(uint64(message+0) & 0xff) - 4, modulo 2^64',
            dispatch_x3=0, dispatch_x4='message+0x14', virtual_call='0x25c90'),
        alternate_immediate_call=dict(header_source=window(0x25600, 0x2562C),
            parameter_source=window(0x256F8, 0x25724),
            note='Alternate one-level caller at 25720: message pointer loaded from manager+48, index from message+18, command message+1c; no queue helper expansion.'),
        strings=names,
        remaining='No function at this boundary reads transport MMIO. Message storage/arrival, object allocation, endpoint state and rings remain explicit runtime inputs.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'discovery.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(dispatch_words=171, caller_words=105,
                          caller='0x25b90', dispatch_call='0x25c90', case6='0x17324')))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    discover(a.payload, a.output)
