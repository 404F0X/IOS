"""Capture the complete outbound writer and its directly required local helpers."""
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
        data = read_va(raw, image['segments'], start, end-start)
        insns = list(cs.disasm(data, start))
        assert len(insns)*4 == len(data)
        return dict(entry=hex(start), end=hex(end), raw=data.hex(),
            words=[[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in insns])
    strings = []
    for address in (0xB930C, 0xB937F, 0xB9387, 0xB9394, 0xB93F5, 0xB946D, 0xB94BA):
        value = read_va(raw, image['segments'], address, 200).split(b'\0')[0]
        strings.append(dict(address=hex(address), text=value.decode()))
    result = dict(uuid=image['uuid'], writer=window(0x26294, 0x26874),
        target_copy=window(0x936D0, 0x93974), clean_wrapper=window(0x95974, 0x959AC),
        invalidate_wrapper=window(0x95A64, 0x95A84),
        cache_enabled_implementation_evidence=window(0x959AC, 0x95A08),
        invalidate_tail=window(0xA5494, 0xA549C), strings=strings,
        interface=dict(x0='writer object', x1='pMsg', x2='msgLen', w3='record word at +8',
            w4='record word at +0', return_w0='0 on success; UINT32_MAX for insufficient space'),
        object_fields={'0x8': 'signed log level', '0x40': 'shared ring pointer',
            '0x50': 'dataBufSize, uint32', '0x54': 'reader flag (must be zero)',
            '0x58': 'optional no-argument notification callback',
            '0x7c': 'successful-write counter', '0x98': 'optional doorbell address',
            '0xa0': 'doorbell uint32 value'},
        shared_fields={'0': 'data size, uint32', '4': 'version (masked with 0xfffe0000)',
            '0x40': 'read offset, uint32', '0x80': 'write offset, uint32', '0xc0': 'data start'},
        reservation='align_up(msgLen+0x10, 0x40); record carries 0x10 header plus msgLen bytes',
        publication=['invalidate shared header 0xc0', 'validate ring header and select space',
            'store three uint32 record fields and target-copy message at +0x10',
            'clean record msgLen+0x10', 'store new shared write offset', 'clean write-offset field 4 bytes',
            'callback if nonnull, otherwise optional uint32 doorbell write', 'increment successful-write counter'],
        cache_global=dict(address='0xd9d70', width=4,
            meaning='nonzero enables actual maintenance; zero takes target ret',
            payload_initial_bytes=read_va(raw, image['segments'], 0xD9D70, 4).hex(),
            runtime_provenance='runtime value is an explicit fixture, not inferred from payload initial bytes'),
        enabled_cache_boundaries=['0xa5494 invalidate tail to cache loop', '0x959ac clean cache loop',
            '0xa53b8 whole-cache/large clean branch'],
        scope='Complete writer and target copy; cache wrapper zero-mode is real code. Enabled cache maintenance, callback and MMIO remain explicit architecture/service boundaries.')
    output.mkdir(parents=True, exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(writer_words=376, copy_words=169, wrapper_words=22, new_words=567)))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    discover(a.payload,a.output)
