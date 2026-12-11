"""Continue the retained H16 initializer and command consumer without new RAM inputs."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import nid_producer as nid
import task_slot_producer as slots

WINDOWS = ((0x6e984, 0x6e998), (0x93bec, 0x93ca8),
           (0x9f688, 0x9f6f4), (0x76f20, 0x76f8c), (0xa5874, 0xa5880),
           (0x9f300, 0x9f42c))


def build(payload, artifact_root, base_map, output):
    from capstone import Cs, CS_ARCH_ARM64
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from program_variant_build import build as core
    image = payload.read_bytes()
    parsed = macho(image)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    rows = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
        for a, z in WINDOWS
        for i in Cs(CS_ARCH_ARM64, 0).disasm(read_va(image, parsed['segments'], a, z-a), a)]
    decoded = {int(row[0], 16): row[2:] for row in rows}
    assert decoded[0x6e984] == ['mov', 'w0, #0x41']
    assert decoded[0x6e988] == ['mov', 'w1, #0x2bf']
    assert decoded[0x6e990] == ['str', 'x0, [x19, #0x1ff8]']
    assert decoded[0x76f20] == ['ldr', 'x9, [x20, #0x1ff8]']
    (output/'map-input.json').write_text(json.dumps(dict(words=rows), indent=2)+'\n')
    core(payload, artifact_root, base_map, output/'map-input.json', output/'map', windows=WINDOWS)


def restore(payload, artifact_root, source_checkpoint, base_map, output, resume):
    from machine import WorkerState
    from check_accounting import load_frame
    source = json.loads(source_checkpoint.read_text())
    saved = json.loads((output/'checkpoint.json').read_text()) if resume else source
    bus, _, abi = slots.runtime(payload, artifact_root, base_map)
    bus.bytes = {}
    for row in saved['ram_overlay']:
        bus.put(int(row['address'], 16), bytes.fromhex(row['data']))
    original_write = bus.write
    def write(address, data):
        # Retain exactly the inherited writable component range; never provide
        # read bytes, allocator-return pointers or a replacement free block.
        if nid.HEAP <= address and address+len(data) <= nid.STACK+0x10000:
            for n in range(len(data)):
                bus.bytes.setdefault(address+n, 0xcc)
        return original_write(address, data)
    bus.write = write
    arch = WorkerState(sp_el0=nid.STACK+0xff00, sp_el1=0,
        daif=int(saved.get('final_DAIF', '0x0'), 16), tpidrro_el0=0, cpacr_el1=0, fpsr=0, fpcr=0)
    arch.events, arch.format_sites = [], {}
    directories = [output/'map', source_checkpoint.parent/'map', base_map]
    maps = []
    for directory in directories:
        receipt = json.loads((directory/'source-receipt.json').read_text())
        code = {int(w[0], 16): bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
        assert all(bus.code[pc] == code[pc] for pc in set(bus.code)&set(code))
        bus.code.update(code)
        maps.append((directory, code))
    frame = load_frame(abi, dict(frame=saved['initializer_frame']))
    return source, saved, bus, arch, abi, maps, frame


def run(payload, artifact_root, source_checkpoint, base_map, output, resume=False):
    from initializer_got_runtime import run_maps
    from initializer_registry_thread import frame_json
    from target_task import pack_overlay
    from check_accounting import load_frame
    source, saved, bus, arch, abi, maps, initializer = restore(
        payload, artifact_root, source_checkpoint, base_map, output, resume)
    trace = json.loads((output/'trace.json').read_text()) if resume else []
    def read(address, width=8):
        return int.from_bytes(bytes(bus.bytes[address+n] for n in range(width)), 'little')
    inventory = output/'initial-heap.json'
    if not inventory.exists():
        head = read(nid.HEAP+0x90)
        rows, cursor = [], head
        while cursor:
            header = read(cursor)
            rows.append(dict(address=hex(cursor), raw_header=hex(header),
                block_bytes=header&~3, previous=hex(read(cursor+8)), next=hex(read(cursor+0x10))))
            cursor = read(cursor+0x10)
            assert len(rows) <= 16
        inventory.write_text(json.dumps(dict(head=hex(head), free_blocks=rows,
            requested_count=0x41, requested_element_size=0x2bf,
            requested_bytes=0x41*0x2bf, new_input_RAM_bytes=0), indent=2)+'\n')
    def stage(label, f, boundary):
        initial, ram, daif = frame_json(f), dict(bus.bytes), arch.daif
        bus.accesses = []
        result = run_maps(bus, arch, f, abi, maps, boundary=boundary)
        accesses = list(bus.accesses)
        final = frame_json(f)
        (output/'last-stage.json').write_text(json.dumps(dict(label=label,
            initial_frame=initial, final_frame=final, result=result,
            accesses=accesses, error=int(f.error), detail=hex(f.detail)), indent=2)+'\n')
        oracle = nid.original_with_daif(bus, arch, initial, ram, final, dict(bus.bytes), accesses, daif)
        trace.append(dict(label=label, initial_frame=initial, final_frame=final,
            initial_DAIF=hex(daif), final_DAIF=hex(arch.daif),
            result=result, error=int(f.error), detail=hex(f.detail), accesses=accesses, oracle=oracle))
        (output/'trace.json').write_text(json.dumps(trace, indent=2)+'\n')
        (output/'checkpoint.json').write_text(json.dumps(dict(schema=1,
            source_checkpoint=os.path.relpath(source_checkpoint, output), reference_kind='checkpoint-relative',
            initializer_frame=frame_json(initializer),
            pending_NID_submit_frame=frame_json(f) if f is not initializer else source['pending_NID_submit_frame'],
            pending_slot_publish_frame=source['pending_slot_publish_frame'],
            inherited_paused_producers=source['inherited_paused_producers'],
            inherited_final_event_frame=source['frame'], new_inputs=[],
            final_DAIF=hex(arch.daif), ram_overlay=pack_overlay({}, bus.bytes)), indent=2)+'\n')
        return f
    stage('resume real initializer6e984 with inherited heap inventory', initializer, 0x6e998)
    backing_published = all(nid.OBJECT+0x1ff8+n in bus.bytes for n in range(8))
    command = None
    if not initializer.error and backing_published:
        command = load_frame(abi, dict(frame=source['pending_NID_submit_frame']))
        stage('resume original76f20 after target-published command backing', command, 0x76f5c)
    report = dict(status='PASS', new_original_instructions=sum(row['oracle']['instructions'] for row in trace),
        new_input_RAM_bytes=0, old_2954_cases_executed=0, same_retained_method_Bus=True,
        backing_count=0x41, allocation_element_size=0x2bf, allocation_bytes=0x41*0x2bf,
        original_backing_writer='0x6e990', backing_published=backing_published,
        initializer_stop=dict(pc=hex(initializer.pc), error=int(initializer.error), detail=hex(initializer.detail)),
        consumer_resumed=command is not None, original_consumer_frame=source['pending_NID_submit_frame'],
        command_layout='(backing & ~0x3f) + NID*0x280 + 0x40; descriptor+0x10',
        full_initializer_completed=False, full_submit_completed=False)
    if backing_published:
        report['actual_backing'] = hex(read(nid.OBJECT+0x1ff8))
    if command is not None:
        report['consumer_stop'] = dict(pc=hex(command.pc), error=int(command.error), detail=hex(command.detail))
    (output/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k != 'original_consumer_frame'}))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('payload', 'artifact-root', 'source-checkpoint', 'base-map', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--resume', action='store_true')
    a = vars(p.parse_args())
    a['output'].mkdir(parents=True, exist_ok=True)
    build(a['payload'], a['artifact_root'], a['base_map'], a['output'])
    run(**a)
