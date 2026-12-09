"""Record target CIndexPool acquisition and the direct ready-queue pop body."""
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

    strings = []
    for address in (0xB8D0F, 0xB8D83, 0xB8D93):
        value = read_va(raw, image['segments'], address, 150).split(b'\0')[0]
        strings.append(dict(address=hex(address), text=value.decode()))
    result = dict(uuid=image['uuid'], acquire=window(0x22C64, 0x22D20),
        queue_pop=window(0x2082C, 0x20870), assertions_and_source=strings,
        actual_caller=window(0x19824, 0x19864), ring_submit=window(0x19BD8, 0x19C04),
        interface=dict(x0='CIndexPool object',
            return_x0='UINT64_MAX for empty queue, otherwise dequeued encoded value minus one',
            fields={'0x18': 'free-node head', '0x20': 'ready head', '0x28': 'ready tail',
                '0x30': 'ready count', '0x38': 'outstanding', '0x40': 'entries'},
            node={'0': 'next pointer', '8': 'one-based index value'}),
        ordering=['pop ready node (or return 0)', 'recycle node to free list and decrement ready count',
            'empty value returns UINT64_MAX', 'index=encoded-1', 'assert index<entries',
            'increment outstanding', 'assert outstanding<=entries', 'return index'],
        boundary='The two complete functions contain no lock, atomic or scheduling operation. Assertion failure calls 0x291a4; producer of object contents is outside this scope.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'discovery.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(acquire_words=47, queue_pop_words=17, new_words=64)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    discover(a.payload, a.output)
