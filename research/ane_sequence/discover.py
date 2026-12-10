"""Capture the complete local endpoint resource-index function, one level only."""
import argparse
import json
from pathlib import Path
import sys

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va


def discover(payload, output):
    raw = payload.read_bytes()
    image = macho(raw)
    assert image['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, 0)
    def window(start, end):
        data = read_va(raw, image['segments'], start, end - start)
        insns = list(cs.disasm(data, start))
        assert len(insns) * 4 == len(data)
        return dict(entry=hex(start), end=hex(end), raw=data.hex(),
            words=[[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in insns])
    assertions = []
    for address in (0xB63C4, 0xB7651):
        text = read_va(raw, image['segments'], address, 100).split(b'\0')[0]
        assertions.append(dict(address=hex(address), text=text.decode()))
    result = dict(uuid=image['uuid'], body=window(0x1A488, 0x1A554),
        actual_caller=window(0x19818, 0x19864),
        endpoint_argument_source=window(0x196B8, 0x196E0), assertions=assertions,
        interface=dict(x0='manager', w1='endpoint, unsigned <4',
            resource_pointer='uint64(manager + uint32(endpoint)*8 + 0x47ec)',
            counter='uint32(manager+0x26c), incremented modulo 2^32',
            mode='uint8(manager+0x180)',
            nonzero_mode_return='0xfffe; source constant, no external call',
            zero_mode_call=dict(pc='0x1a540', target='0x22c64', x0='loaded pResourceIndex[endpoint]'),
            external_return='low16 of W0; local return masks with 0xffff'),
        ordering=['endpoint bounds', 'load resource pointer and null assertion',
                  'load counter', 'load mode byte', 'store incremented counter',
                  'mode branch', 'constant return or external resource-index call'],
        scope='Complete 51-word local function; 22c64 and assertion service 291a4 remain exact external boundaries.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'discovery.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(entry='0x1a488', end='0x1a554', words=51,
                          ABI='X0=manager,W1=endpoint', next_zero_mode_service='0x22c64')))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    discover(a.payload, a.output)
