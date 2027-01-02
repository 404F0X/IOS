"""Bound one ANE endpoint-state writer and its immediate call-site evidence."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va

ENTRY, END = 0x1A554, 0x1A60C


def discover(payload, output):
    raw = payload.read_bytes()
    image = macho(raw)
    assert image['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, 0)
    def window(start, end):
        code = read_va(raw, image['segments'], start, end - start)
        decoded = list(cs.disasm(code, start))
        assert len(decoded) * 4 == len(code)
        return dict(start=hex(start), end=hex(end), raw_hex=code.hex(),
            instructions=[dict(pc=hex(i.address), bytes=i.bytes.hex(),
                               mnemonic=i.mnemonic, operands=i.op_str) for i in decoded])
    def word(pc):
        return struct.unpack('<I', read_va(raw, image['segments'], pc, 4))[0]
    assert word(0x1A578) == 0xB902C102
    assert word(0x199B8) == 0x940002E7
    assert word(0x17330) == 0x94000793
    table = struct.unpack('<11i', read_va(raw, image['segments'], 0x17490, 44))
    assert 0x17228 + table[6] == 0x17324
    strings = []
    for address in (0xB6160, 0xB75FB, 0xB761E):
        content = read_va(raw, image['segments'], address, 100).split(b'\0')[0]
        strings.append(dict(address=hex(address), text=content.decode()))
    result = dict(uuid=image['uuid'], source='target payload bytes',
        writer=window(ENTRY, END),
        immediate_writer_caller=window(0x19990, 0x199C0),
        sendbuf_immediate_caller=window(0x17324, 0x1733C),
        dispatcher_inputs=window(0x171E4, 0x17238),
        dispatcher_switch=dict(address='0x17490', base='0x17228', index=6,
            targets=[hex(0x17228 + n) for n in table]), assertions=strings,
        interface=dict(x0='manager pointer, caller parameter', w1='endpoint ID (low32)',
            w2='new endpoint state (low32)', x30='caller return PC',
            state_store='manager + uint32(endpoint)*0x1130 + 0x2c0',
            transition_counter='manager + uint32(endpoint)*0x1130 + uint32(newState)*4 + 0x135c'),
        observed_writer_call=dict(pc='0x199b8', new_state=0,
            note='Inside accepted SendBufMsg body; only this immediate call was observed. Other state inputs in the local case are explicit writer parameters.'),
        next_boundary='Manager allocation/lifetime and ring objects remain caller inputs; stop at this nearest state writer.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'discovery.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(entry=hex(ENTRY), end=hex(END), instructions=46,
                         state_store='0x1a578', writer_call='0x199b8', direct_sendbuf_call='0x17330')))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    discover(a.payload, a.output)
