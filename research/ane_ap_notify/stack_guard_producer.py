"""Bind the real STKG producer on the retained H16 method Bus.

No firmware-template guard is installed as live patchbay input. The pending
allocator and NID Frames remain intact while this explicit producer call runs.
"""
import argparse, ctypes as C, json, os
from pathlib import Path
import command_backing as command
import nid_producer as nid
import task_slot_producer as slots

ENTRY, LENGTH, DATA, GUARD, RETURN = 0x93510, 0xda884, 0xda888, 0xd9cb0, 0x75080000


def build(payload, artifact_root, base_map, output):
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from capstone import Cs, CS_ARCH_ARM64
    from program_variant_build import build as core
    raw = payload.read_bytes(); parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    ranges = [(ENTRY, 0x93528)]
    rows = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
            for a, z in ranges
            for i in Cs(CS_ARCH_ARM64, 0).disasm(read_va(raw, parsed['segments'], a, z-a), a)]
    decoded = {int(row[0], 16):row[2:] for row in rows}
    assert decoded[0x93518] == ['ldr', 'w2, [x1], #4']
    assert decoded[0x93524] == ['b', '#0x936d0']
    record = read_va(raw, parsed['segments'], 0xda880, 16)
    assert record == bytes.fromhex('474b545308000000ff0a000000000000')
    source = dict(words=rows, patchbay_record=dict(tag='STKG', address='0xda880',
        length_field=hex(LENGTH), data_field=hex(DATA), destination=hex(GUARD),
        firmware_template_bytes=record.hex(), live_patchbay_state_known=False),
        copy_writer=dict(read='0x937f8', write='0x937fc', implementation='original memcpy936d0'),
        startup_caller='0x95054 BL 93510', firmware_template_admitted_as_live=False)
    (output/'source.json').write_text(json.dumps(source, indent=2)+'\n')
    core(payload, artifact_root, base_map, output/'source.json', output/'map', windows=ranges)
    return source


def run(payload, artifact_root, checkpoint, base_map, output):
    from check_accounting import load_frame
    from initializer_got_runtime import run_maps
    from initializer_registry_thread import frame_json
    from target_task import pack_overlay
    output.mkdir(parents=True, exist_ok=True)
    assert not (output/'checks.json').exists(), 'saved strict producer result already exists'
    record = json.loads(checkpoint.read_text())
    nid_checkpoint = (checkpoint.parent/record['source_checkpoint']).resolve()
    _, saved, bus, arch, abi, maps, initializer = command.restore(
        payload, artifact_root, nid_checkpoint, base_map, checkpoint.parent, True)
    source = build(payload, artifact_root, base_map, output)
    receipt = json.loads((output/'map/source-receipt.json').read_text())
    code = {int(w[0], 16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    assert all(bus.code[pc] == code[pc] for pc in set(code)&set(bus.code))
    bus.code.update(code); maps.insert(0, (output/'map', code))
    assert initializer.pc == 0x9f328
    assert all(GUARD+n not in bus.bytes and DATA+n not in bus.bytes for n in range(8))
    assert all(LENGTH+n not in bus.bytes for n in range(4))
    # Explicit guard-initializer function ABI, not a fabricated return from the
    # interrupted allocator. The initializer tail-calls memcpy, which owns its
    # own callee stack below this SP when the record length becomes available.
    guard = load_frame(abi, dict(frame=saved['initializer_frame']))
    guard.pc, guard.error, guard.detail, guard.x[30] = ENTRY, 0, 0, RETURN
    initial, ram, daif = frame_json(guard), dict(bus.bytes), arch.daif
    bus.accesses = []
    result = run_maps(bus, arch, guard, abi, maps, boundary=RETURN)
    accesses, final = list(bus.accesses), frame_json(guard)
    metadata = dict(schema=1, source_checkpoint=os.path.relpath(checkpoint, output),
        reference_kind='checkpoint-relative', frame=final,
        pending_runtime_initializer_frame=saved['initializer_frame'],
        pending_NID_submit_frame=saved['pending_NID_submit_frame'],
        pending_slot_publish_frame=saved['pending_slot_publish_frame'],
        inherited_paused_producers=saved['inherited_paused_producers'],
        final_DAIF=hex(arch.daif), new_inputs=[], ram_overlay=pack_overlay({}, bus.bytes),
        function_entry_ABI='guard initializer93510 on own retained method Bus; parent Frames suspended',
        live_patchbay_state_known=False, firmware_template_admitted_as_live=False)
    target = output/'target.json'
    target.write_text(json.dumps(dict(metadata, execution=dict(initial_frame=initial,
        result=result, accesses=accesses)), indent=2)+'\n')
    oracle = nid.original_with_daif(bus, arch, initial, ram, final, dict(bus.bytes), accesses, daif)
    assert guard.pc == 0x93518 and guard.error == 1 and guard.detail == LENGTH
    assert oracle['instructions'] == 2 and bus.bytes == ram
    assert all(GUARD+n not in bus.bytes for n in range(8))
    checks = dict(status='PASS', new_original_instructions=oracle['instructions'],
        comparisons=oracle['comparisons'], new_input_RAM_bytes=0, stop=hex(guard.pc),
        required=dict(address=hex(LENGTH), width=4, role='loaded STKG record length'),
        guard_published=False, runtime_allocator_resumed=False,
        original_allocator_and_consumer_Frames_retained=True,
        firmware_template_admitted_as_live=False, old_cases_reexecuted=0)
    (output/'checkpoint.json').write_text(json.dumps(dict(metadata, check=checks), indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(checks, indent=2)+'\n')
    print(json.dumps(checks, indent=2))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('payload', 'artifact-root', 'checkpoint', 'base-map', 'output'):
        p.add_argument('--'+name, required=True, type=Path)
    run(**vars(p.parse_args()))
