"""Target memset entry, shared zero body, and the following message stores."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va


def discover(payload, output):
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, 0)
    def window(start, end):
        data = read_va(raw, parsed['segments'], start, end - start)
        insns = list(cs.disasm(data, start))
        assert len(insns) * 4 == len(data)
        return dict(start=hex(start), end=hex(end), raw=data.hex(),
            words=[[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in insns])
    assert struct.unpack('<I', read_va(raw, parsed['segments'], 0x935C8, 4))[0] == 0x17FFFFDF
    report = dict(uuid=parsed['uuid'], code=window(0x93544, 0x936D0),
        message_assembly=window(0x194D4, 0x19520),
        zero_buffer_state_branch=window(0x196B8, 0x196F8),
        next_service=window(0x19818, 0x19840),
        header_constant=dict(address='0xb02c0', raw=read_va(raw, parsed['segments'], 0xB02C0, 8).hex()),
        interface=dict(entry='0x935b4', x0='destination', x1='fill byte, low8 consumed', x2='uint64 length',
            return_x0='original destination', zero_branch='0x935c8 -> shared body 0x93544',
            note='935b4 is the actual prologue/body, not an import veneer; 93544 expects the already-created 16B frame'),
        zero_architecture=dict(pc='0x93588', instruction='dc zva, x3',
            required='Explicit zero-block architecture granule; existing R77 DC lift currently accepts 64B only'),
        remaining='Next valid state1/bufNbr0 service at 0x1a488, X0=manager. Runtime manager/message/rings and 64B DC granule remain explicit inputs.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'discovery.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(entry='0x935b4', shared_zero='0x93544', words=99, next_service='0x1a488')))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    discover(a.payload, a.output)
