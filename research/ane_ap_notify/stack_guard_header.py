"""Resume STKG copy with its target-proven immutable record length.

RTBuddy replaces payload bytes using read_random; the record header survives.
Only the four-byte length is admitted. No entropy or live guard is invented.
"""
import argparse
import json
import os
import sys
import uuid
from pathlib import Path

import command_backing as command
import nid_producer as nid
import stack_guard_producer as guard


def ap_source(kernel, output):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'recovery'))
    from rebind_21g93 import KC, commands
    from capstone import Cs, CS_ARCH_ARM64
    image = KC(kernel)
    prefix = 0xfffffe0000000000
    disassembler = Cs(CS_ARCH_ARM64, 0)
    functions = []
    for entry, end in ((0xa698318, 0xa69842c), (0xa67b2f0, 0xa67b400),
                       (0xa6979f0, 0xa697bbc), (0x8138a3c, 0x8138ae8)):
        address = prefix + entry
        _, section = image.word(address)
        extent = dict(entry=hex(address), end=hex(prefix+end),
                      source='explicit target code window')
        words = []
        for pc in range(address, int(extent['end'], 16), 4):
            raw, owner = image.word(pc)
            assert owner['member'] == section['member']
            decoded = list(disassembler.disasm(raw, pc))
            assert len(decoded) == 1
            insn = decoded[0]
            words.append([hex(pc), raw.hex(), insn.mnemonic, insn.op_str])
        functions.append(dict(extent, member=section['member'], words=words))
    decoded = {int(row[0], 16)-prefix: row[2:]
               for function in functions for row in function['words']}
    expected = {
        0xa698340: ['bl', '#0xfffffe000a67b2f0'],
        0xa6983a8: ['bl', '#0xfffffe0008138a3c'],
        0xa6983b4: ['bl', '#0xfffffe0008138a3c'],
        0xa6983e4: ['udiv', 'w8, w21, w0'],
        0xa6983e8: ['msub', 'w8, w8, w0, w21'],
        0xa6983ec: ['strb', 'wzr, [x20, w8, uxtw]'],
        0xa67b3b0: ['add', 'w1, w21, #8'],
        0xa67b3b4: ['ldr', 'w2, [x22, #4]'],
        0xa67b3dc: ['ldr', 'w1, [x22, #4]'],
        0xa697acc: ['bl', '#0xfffffe000a67b400'],
        0xa697adc: ['bl', '#0xfffffe000a684778'],
    }
    assert all(decoded[pc] == value for pc, value in expected.items())
    assert ['b', '#0xfffffe00085875b4'] in decoded.values()
    member = image.members['com.apple.driver.RTBuddy']
    identities = {}
    for name, offset in [('kernelcache', 0), ('RTBuddy', member['header'])]:
        identities[name] = [str(uuid.UUID(bytes=image.raw[pos+8:pos+24]))
            for cmd, pos, length in commands(image.raw, offset) if cmd == 0x1b]
    assert identities['kernelcache'] == ['5b7731ea-0440-fa0c-7929-128cb881cd56']
    proof = dict(kernel=str(kernel), build='21G93', identities=identities,
        functions=functions,
        header_preservation=dict(view_start='record+8', view_size='record.length',
            view_factory='OSData::withBytesNoCopy@fffffe00085875b4',
            payload_writer='read_random@fffffe0008138a3c',
            payload_final_writer='fffffe000a6983ec',
            writeback='fffffe000a697adc',
            admitted_fields=['record.length'], admitted_entropy_bytes=0),
        native_AP_PRNG_state_available=False)
    (output / 'ap-source.json').write_text(json.dumps(proof, indent=2)+'\n')
    return proof


def run(payload, kernel, artifact_root, checkpoint, base_map, output):
    from check_accounting import load_frame
    from initializer_got_runtime import run_maps
    from initializer_registry_thread import frame_json
    from target_task import pack_overlay
    output.mkdir(parents=True, exist_ok=True)
    assert not (output/'checks.json').exists(), 'saved continuation already checked'
    cached = json.loads((output/'target.json').read_text()) if (output/'target.json').exists() else None
    saved = json.loads(checkpoint.read_text())
    command_checkpoint = (checkpoint.parent / saved['source_checkpoint']).resolve()
    command_saved = json.loads(command_checkpoint.read_text())
    nid_checkpoint = (command_checkpoint.parent / command_saved['source_checkpoint']).resolve()
    _, _, bus, arch, abi, maps, _ = command.restore(
        payload, artifact_root, nid_checkpoint, base_map, command_checkpoint.parent, True)
    bus.bytes = {}
    for row in saved['ram_overlay']:
        bus.put(int(row['address'], 16), bytes.fromhex(row['data']))
    arch.daif = int(saved['final_DAIF'], 16)
    directory = checkpoint.parent / 'map'
    receipt = json.loads((directory/'source-receipt.json').read_text())
    code = {int(w[0], 16): bytes.fromhex(w[1])
            for function in receipt['functions'] for w in function['words']}
    assert all(bus.code[pc] == code[pc] for pc in set(bus.code)&set(code))
    bus.code.update(code)
    maps.insert(0, (directory, code))
    frame = load_frame(abi, dict(frame=saved['frame']))
    assert frame.pc == 0x93518 and saved['check']['required']['address'] == hex(guard.LENGTH)
    assert all(guard.LENGTH+n not in bus.bytes for n in range(4))
    assert all(guard.DATA+n not in bus.bytes and guard.GUARD+n not in bus.bytes for n in range(8))
    if not (output/'ap-source.json').exists():
        ap_source(kernel, output)
    record = json.loads((checkpoint.parent/'source.json').read_text())['patchbay_record']
    template = bytes.fromhex(record['firmware_template_bytes'])
    assert template[:8] == bytes.fromhex('474b545308000000')
    length = template[4:8]
    bus.put(guard.LENGTH, length)
    new_input = dict(address=hex(guard.LENGTH), data=length.hex(),
        source='target STKG header, unchanged by target RTBuddy payload randomization',
        raw_record_reference=os.path.relpath(checkpoint.parent/'source.json', output),
        AP_proof='ap-source.json', provenance='firmware-static-preserved-header')
    frame.error = frame.detail = 0
    initial, ram, daif = frame_json(frame), dict(bus.bytes), arch.daif
    bus.accesses = []
    if cached is None:
        result = run_maps(bus, arch, frame, abi, maps, boundary=guard.RETURN)
        final, accesses = frame_json(frame), list(bus.accesses)
    else:
        # A failed host postcondition must not rerun the retained target path.
        assert cached['execution']['initial_frame'] == initial
        result, accesses = cached['execution']['result'], cached['execution']['accesses']
        frame = load_frame(abi, dict(frame=cached['frame']))
        assert frame.pc == 0x937f8
        assert result['stop'] == ['strict', [[0x937f8, guard.DATA, 8]]]
        frame.error, frame.detail = 1, guard.DATA
        bus.bytes = {}
        for row in cached['ram_overlay']:
            bus.put(int(row['address'], 16), bytes.fromhex(row['data']))
        arch.daif = int(cached['final_DAIF'], 16)
        final = frame_json(frame)
    metadata = {key: saved[key] for key in (
        'pending_runtime_initializer_frame', 'pending_NID_submit_frame',
        'pending_slot_publish_frame', 'inherited_paused_producers')}
    metadata.update(schema=1, source_checkpoint=os.path.relpath(checkpoint, output),
        reference_kind='checkpoint-relative', frame=final, final_DAIF=hex(arch.daif),
        new_inputs=[new_input], ram_overlay=pack_overlay({}, bus.bytes),
        live_patchbay_payload_known=False, guard_published=False,
        function_entry_ABI=saved['function_entry_ABI'])
    (output/'target.json').write_text(json.dumps(dict(metadata,
        execution=dict(initial_frame=initial, result=result, accesses=accesses)), indent=2)+'\n')
    oracle = nid.original_with_daif(bus, arch, initial, ram, final, dict(bus.bytes), accesses, daif)
    (output/'oracle.json').write_text(json.dumps(oracle, indent=2)+'\n')
    assert frame.error == 1 and frame.detail == guard.DATA
    # The real memcpy pushes FP/LR below the current SP before its first read.
    # Suspended callers' live stack at/above their SP remains unchanged.
    changed = {a for a in ram.keys() | bus.bytes.keys() if ram.get(a) != bus.bytes.get(a)}
    old_sp = int(initial['sp'], 16)
    assert changed <= set(range(old_sp-16, old_sp))
    assert sum(row[3] for row in accesses if row[0] == 'w') == 16
    assert all(guard.GUARD+n not in bus.bytes for n in range(8))
    check = dict(status='PASS', new_original_instructions=oracle['instructions'],
        comparisons=oracle['comparisons'], new_input_RAM_bytes=4,
        new_input_role='immutable record length only', stop=hex(frame.pc),
        memcpy_stack_bytes_written=16,
        required=dict(address=hex(frame.detail), width=8, role='AP-randomized STKG payload'),
        guard_published=False, entropy_admitted=False, runtime_allocator_resumed=False,
        original_allocator_and_consumer_Frames_retained=True, old_cases_reexecuted=0)
    (output/'checkpoint.json').write_text(json.dumps(dict(metadata, check=check), indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(check, indent=2)+'\n')
    print(json.dumps(check, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('payload', 'kernel', 'artifact-root', 'checkpoint', 'base-map', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    run(**vars(parser.parse_args()))
