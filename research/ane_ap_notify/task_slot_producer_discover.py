"""Read target H16 task-slot writers; never create runtime slot contents."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va


def discover(payload, output):
    from capstone import Cs, CS_ARCH_ARM64
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    cs = Cs(CS_ARCH_ARM64, 0)
    start, end = 0x68000, 0x7f000
    instructions = list(cs.disasm(read_va(raw, parsed['segments'], start, end-start), start))
    rows = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in instructions]
    selected = [r for r in rows if any(x in r[3] for x in
        ('#0x2458', '#0x2278', '#0x2298', '#0x2290', '#0x2014', '#0x910', '#0x488'))]
    output.mkdir(parents=True, exist_ok=True)
    (output/'exe-loop.asm').write_text('\n'.join(' '.join(r) for r in rows)+'\n')
    (output/'writer-candidates.json').write_text(json.dumps(selected, indent=2)+'\n')
    dependencies = []
    for a, z in ((0x4351c, 0x43598), (0x94660, 0x94720), (0x22c64, 0x22d70)):
        dependencies.extend([[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
            for i in cs.disasm(read_va(raw, parsed['segments'], a, z-a), a)])
    (output/'dependencies.asm').write_text('\n'.join(' '.join(r) for r in dependencies)+'\n')
    print(json.dumps(selected))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    discover(**vars(p.parse_args()))
