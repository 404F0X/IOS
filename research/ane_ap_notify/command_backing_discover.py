"""Bind only the native command-backing initialization/consumer windows."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va

WINDOWS = ((0x6e984, 0x6ea80), (0x76f20, 0x77024), (0x93bec, 0x93ca8),
           (0x9f688, 0x9f6f4), (0xa5874, 0xa58a0), (0x9f300, 0x9f454),
           (0xa50a0, 0xa50ac))


def discover(payload, output):
    from capstone import Cs, CS_ARCH_ARM64
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    rows = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
            for a, z in WINDOWS
            for i in Cs(CS_ARCH_ARM64, 0).disasm(read_va(raw, parsed['segments'], a, z-a), a)]
    output.mkdir(parents=True, exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(dict(words=rows), indent=2)+'\n')
    (output/'dependencies.asm').write_text('\n'.join(' '.join(row) for row in rows)+'\n')
    print(json.dumps(dict(words=len(rows), output=str(output))))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    discover(**vars(p.parse_args()))
