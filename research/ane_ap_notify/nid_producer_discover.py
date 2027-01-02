"""Original target NID constructor, allocator and resource-lock instructions."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va

WINDOWS = ((0x6e95c, 0x6e984), (0x229dc, 0x22a50), (0x203d8, 0x20870),
           (0x34a70, 0x34a98), (0x9b964, 0x9bb10), (0x9c334, 0x9c358),
           (0x9c040, 0x9c154), (0x76ec8, 0x76f20), (0x77704, 0x77818),
           (0x940b4, 0x94140), (0x93ac8, 0x93bec))


def discover(payload, output):
    from capstone import Cs, CS_ARCH_ARM64
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    cs = Cs(CS_ARCH_ARM64, 0)
    rows = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
        for a, z in WINDOWS
        for i in cs.disasm(read_va(raw, parsed['segments'], a, z-a), a)]
    output.mkdir(parents=True, exist_ok=True)
    (output/'dependencies.asm').write_text('\n'.join(' '.join(w) for w in rows)+'\n')
    (output/'discovery.json').write_text(json.dumps(dict(words=rows), indent=2)+'\n')
    print(json.dumps(dict(words=len(rows), output=str(output))))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    discover(**vars(p.parse_args()))
