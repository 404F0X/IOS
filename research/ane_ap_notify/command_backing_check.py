"""Offline provenance and actual-heap-exhaustion check; execute no target code."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va


def unpack(rows):
    ram = {}
    for row in rows:
        address = int(row['address'], 16)
        ram.update({address+n: b for n, b in enumerate(bytes.fromhex(row['data']))})
    return ram


def check(output, payload=None):
    saved = json.loads((output/'checkpoint.json').read_text())
    source = json.loads((output/saved['source_checkpoint']).read_text())
    trace = json.loads((output/'trace.json').read_text())
    checks = json.loads((output/'checks.json').read_text())
    inventory = json.loads((output/'initial-heap.json').read_text())
    payload = payload or output.parent/'source-recovery/recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'
    image = payload.read_bytes()
    parsed = macho(image)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    initial = unpack(source['ram_overlay'])
    ram, writes, reads, faults = dict(initial), [], [], []
    assert saved['new_inputs'] == []
    for stage in trace:
        assert stage['oracle']['comparisons'] == 'all GPR/SIMD/SP/PC/NZCV, full own RAM, ordered write bytes'
        for beat in stage['accesses']:
            op, pc, address, width = beat[:4]
            if op == 'fault':
                assert all(address+n not in ram for n in range(width))
                faults.append(dict(pc=hex(pc), address=hex(address), width=width))
                continue
            data = bytes.fromhex(beat[4])
            assert len(data) == width
            if op == 'r':
                actual = (bytes(ram[address+n] for n in range(width))
                          if all(address+n in ram for n in range(width))
                          else read_va(image, parsed['segments'], address, width))
                assert actual == data, (hex(pc), hex(address))
                reads.append(beat)
            else:
                assert op == 'w'
                ram.update({address+n: b for n, b in enumerate(data)})
                writes.append(beat)
    final = unpack(saved['ram_overlay'])
    assert ram == final
    assert all(0x75001ff8+n not in final for n in range(8))
    assert not checks['backing_published'] and not checks['consumer_resumed']
    assert saved['pending_NID_submit_frame'] == source['pending_NID_submit_frame']
    assert saved['pending_slot_publish_frame'] == source['pending_slot_publish_frame']
    assert inventory['requested_bytes'] == 65*703 == 45695
    needed = max((inventory['requested_bytes']+15)&~7, 32)
    assert needed == 45704
    assert len(inventory['free_blocks']) == 1
    block = inventory['free_blocks'][0]
    assert block['block_bytes'] == 7096 < needed
    head = int(inventory['head'], 16)
    assert any(b[1] == 0x9a404 and b[2] == 0x75040090 for b in reads)
    assert any(b[1] == 0x9a40c and b[2] == head and int.from_bytes(bytes.fromhex(b[4]), 'little')&~3 == 7096 for b in reads)
    assert any(b[1] == 0x9a404 and b[2] == head+0x10 and bytes.fromhex(b[4]) == bytes(8) for b in reads)
    assert all(final[head+n] == initial[head+n] for n in range(7096))
    assert bytes(final[0x50a418+n] for n in range(8)) == bytes(8)
    assert faults == [dict(pc='0x9f328', address='0xd9cb0', width=8)]
    assert saved['initializer_frame']['pc'] == '0x9f328'
    for producer in source['inherited_paused_producers']:
        assert all(final[a] == b for a, b in unpack([producer['live_stack']]).items())
    pending = source['pending_NID_submit_frame']
    lo, hi = int(pending['sp'], 16), int(pending['x'][29], 16)+16
    assert all(final[a] == initial[a] for a in range(lo, hi))
    report = dict(status='PASS', target_instructions_reexecuted=0,
        new_original_instructions=sum(stage['oracle']['instructions'] for stage in trace),
        original_write_beats=len(writes), original_read_beats=len(reads), new_RAM_input_bytes=0,
        exact_final_RAM_from_source_and_original_writes=True,
        requested_bytes=45695, required_block_bytes=needed, inherited_free_block_bytes=7096,
        original_allocator_exhausted_supplied_inventory=True,
        fallback_heap_initializer='0x9f300', runtime_heap_publisher='0x9f408 ->global50ae20 (pending)',
        strict_boundary=faults[-1], backing_published=False,
        original_consumer_frame_preserved=True, NID_submit_stack_preserved_bytes=hi-lo)
    (output/'provenance.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--payload', type=Path)
    check(**vars(p.parse_args()))
