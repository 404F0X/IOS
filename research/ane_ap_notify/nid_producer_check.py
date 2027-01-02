"""Check saved NID production provenance; execute no target instructions."""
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
    payload = payload or output.parent/'source-recovery/recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'
    image = payload.read_bytes()
    parsed = macho(image)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    saved = json.loads((output/'checkpoint.json').read_text())
    source = json.loads((output/saved['source_checkpoint']).read_text())
    trace = json.loads((output/'trace.json').read_text())
    result = json.loads((output/'checks.json').read_text())
    pool_init = json.loads((output/'pool-initialization.json').read_text())
    original = unpack(source['initial_ram']+source['ram_overlay'])
    ram = dict(original)
    for row in saved['new_inputs']:
        data = unpack([row])
        assert not (set(data)&set(original)), row['source']
        ram.update(data)
    descriptor_nid = int(result['descriptor_NID_address'], 16)
    slot_nid = int(result['slot_NID_address'], 16)
    obj = 0x75000000
    assert all(descriptor_nid+n not in ram for n in range(4))
    assert all(obj+0x1fe8+n not in ram for n in range(16))
    writes, checked_reads, image_reads, faults = [], 0, 0, []
    for stage in trace:
        assert stage['oracle']['comparisons'] == 'all GPR/SIMD/SP/PC/NZCV, full own RAM, ordered write bytes'
        for beat in stage['accesses']:
            operation, pc, address, width = beat[:4]
            if operation == 'fault':
                faults.append(dict(pc=hex(pc), address=hex(address), width=width))
                continue
            data = bytes.fromhex(beat[4])
            assert len(data) == width
            if operation == 'r':
                if all(address+n in ram for n in range(width)):
                    actual = bytes(ram[address+n] for n in range(width))
                else:
                    actual = read_va(image, parsed['segments'], address, width)
                    image_reads += 1
                assert actual == data, (hex(pc), hex(address))
                checked_reads += 1
            else:
                assert operation == 'w'
                ram.update({address+n: b for n, b in enumerate(data)})
                writes.append((pc, address, data))
    final = unpack(saved['ram_overlay'])
    assert ram == final, 'final RAM must derive solely from declared inputs and ordered original writes'
    def read(address, width=8):
        return int.from_bytes(bytes(final[address+n] for n in range(width)), 'little')
    def writer(pc, address, value, width):
        assert (pc, address, value.to_bytes(width, 'little')) in writes, (hex(pc), hex(address))
    pool, mutex = int(result['pool'], 16), int(result['mutex'], 16)
    writer(0x6e970, obj+0x1fe8, pool, 8)
    writer(0x6e97c, obj+0x1ff0, mutex, 8)
    writer(0x76f14, descriptor_nid, 1, 4)
    copied = [(pc, address, data) for pc, address, data in writes
              if address <= slot_nid and slot_nid+4 <= address+len(data)]
    assert any(pc in (0x93730, 0x93734) and
               data[slot_nid-address:slot_nid-address+4] == bytes.fromhex('01000000')
               for pc, address, data in copied)
    assert read(descriptor_nid, 4) == read(slot_nid, 4) == 1
    assert pool_init['capacity'] == 63 and pool_init['ready_values'] == list(range(1, 64))
    cells = [int(address, 16) for address in pool_init['cells']]
    assert len(cells) == 63 and [read(cell+8) for cell in cells] == list(range(1, 64))
    assert read(pool+0x20) == cells[1] and read(pool+0x18) == cells[0]
    assert read(pool+0x30) == 62 and read(pool+0x38) == 1 and read(mutex) == 0
    assert read(int(result['event_state_address'], 16)) == 0x456789abcdef0123
    for producer in saved['inherited_paused_producers']:
        stack = unpack([producer['live_stack']])
        assert all(final[address] == b for address, b in stack.items())
    allocation = [stage for stage in trace if stage['label'].startswith('native 77704')][-1]
    pending = saved['pending_NID_submit_frame']
    lo, hi = int(pending['sp'], 16), int(pending['x'][29], 16)+16
    allocation_stack = dict(original)
    allocation_stack.update(unpack(saved['new_inputs']))
    for stage in trace:
        for beat in stage['accesses']:
            if beat[0] == 'w':
                allocation_stack.update({beat[2]+n: b for n, b in enumerate(bytes.fromhex(beat[4]))})
        if stage is allocation:
            break
    assert all(final[a] == allocation_stack[a] for a in range(lo, hi))
    assert faults[-1] == dict(pc='0x76f20', address='0x75001ff8', width=8)
    assert all(obj+0x1ff8+n not in final for n in range(8))
    report = dict(status='PASS', target_instructions_reexecuted=0,
        new_original_instructions=sum(stage['oracle']['instructions'] for stage in trace),
        ordered_original_write_beats=len(writes), saved_read_beats_checked=checked_reads,
        saved_image_read_beats_checked=image_reads,
        all_final_RAM_derived_from_declared_inputs_and_original_writes=True,
        new_descriptor_NID_input_bytes=0, NID=1, ready_before=63, ready_after=62,
        outstanding=1, original_pool_and_mutex_publishers=['0x6e970', '0x6e97c'],
        original_descriptor_NID_writer='0x76f14', original_copy_consumed_NID=True,
        inherited_paused_producer_stacks_preserved=len(saved['inherited_paused_producers']),
        new_NID_submit_stack_preserved_bytes=hi-lo, strict_command_backing=faults[-1])
    (output/'provenance.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--payload', type=Path)
    check(**vars(parser.parse_args()))
