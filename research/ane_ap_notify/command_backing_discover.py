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


def discover(payload, output, runtime_heap_boot=False):
    from capstone import Cs, CS_ARCH_ARM64
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    windows = ((0x83c8, 0x84a4), (0x2c644, 0x2c760),
               (0x93db8, 0x93efc), (0x9f2ac, 0x9f42c)) if runtime_heap_boot else WINDOWS
    rows = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
            for a, z in windows
            for i in Cs(CS_ARCH_ARM64, 0).disasm(read_va(raw, parsed['segments'], a, z-a), a)]
    output.mkdir(parents=True, exist_ok=True)
    result = dict(words=rows)
    if runtime_heap_boot:
        decoded = {int(row[0],16):row[2:] for row in rows}
        expected = {0x83e8:['ldr','x8, #0xd9cd0'],
                    0x8430:['bl','#0x93db8'],
                    0x93dd4:['cmp','x1, #0x100, lsl #12'],
                    0x93df4:['mov','w1, #0x80000'],
                    0x93df8:['bl','#0x9f2ac'],
                    0x93ea8:['bl','#0x99f98']}
        assert all(decoded[pc] == value for pc,value in expected.items())
        top = read_va(raw, parsed['segments'], 0xd9cd0, 8)
        result['runtime_heap_boot'] = dict(
            target_uuid=parsed['uuid'][0], boot_caller='0x83c8',
            memory_end_global='0xd9cd0', firmware_template_memory_end=hex(int.from_bytes(top,'little')),
            firmware_template_memory_end_bytes=top.hex(), template_admitted_as_live=False,
            heap_candidate_start='0x50c0d0', allocator='0x2c644',
            returned_region=dict(base='X0@0x8430',size='[SP+8]@0x842c', required_minimum='>0x100000'),
            runtime_heap_region_bytes=0x80000, runtime_heap_region_writer='0x93df8 -> 0x9f2ac',
            separate_heap=dict(global_pointer='0x50a408', region='returned_region.base+0x80000',
                size='returned_region.size-0x80000', region_writer='0x93ea8 -> 0x99f98'),
            preexisting_runtime_heap_static_bytes=0x1000, target_instructions_executed=0,
            native_region_base_and_size_produced=False)
    (output/'discovery.json').write_text(json.dumps(result, indent=2)+'\n')
    (output/'dependencies.asm').write_text('\n'.join(' '.join(row) for row in rows)+'\n')
    print(json.dumps(dict(words=len(rows), output=str(output))))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--runtime-heap-boot', action='store_true')
    discover(**vars(p.parse_args()))
