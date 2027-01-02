"""Run early VM producers on the retained ANE Bus, keeping its allocator Frame.

Only instruction maps and producer contracts are reused from the VM work.
No VM RAM, thread, architecture bank or PAC token is an input here.
"""
import argparse
import ctypes as C
import gzip
import json
import os
from pathlib import Path

from initializer_got import loader, GOTMemory, macho, RejectImagePAC
from initializer_got_runtime import FormatterPAuth, run_maps, worker, load_frame
from initializer_registry_pool import PoolPAuth, lab_apda_profile
from initializer_registry_permanent import PermanentPAuth
from initializer_registry_seed import SeedArchitecture
from initializer_registry_thread import frame_json
from initializer_registry_thread_discover import B, THREAD, SMR
from ap_pauth import lab_profile, qarma
from research.apfs_pageout.early_vm_inventory_support import (
    STEAL_ENTRY, MAP_INIT_ENTRY, function_abi, producer_static_storage,
    vm_map_fixup_fields,
)

STACK, STACK_SIZE, RETURN = 0x6F000000, 0x10000, 0x7FFF1000


def read_checkpoint(path):
    if path.suffix == '.gz':
        with gzip.open(path, 'rt') as stream:
            return json.load(stream)
    return json.loads(path.read_text())


def prepare(kernel, payload, artifact_root, source_checkpoint, target_maps):
    saved = read_checkpoint(source_checkpoint)
    if saved['architecture']['profile'] != lab_profile()['label']:
        raise ValueError('retained ANE LAB architecture required')
    if saved['architecture']['apda_pool'] != {
        k: v for k, v in lab_apda_profile().items() if k not in ('lo', 'hi')
    }:
        raise ValueError('retained ANE APDA context required')
    if 'registry_seed' not in saved['initializer']:
        raise ValueError('own completed ANE seed lifecycle required')
    raw, outer, ap, ap_image, fixups = loader(kernel, artifact_root)
    member = next(e for e in outer['entries'] if e['id'] == 'com.apple.kernel')
    parsed = macho(raw, member['file_offset'])
    image = type(ap_image)(raw, member['file_offset'], fixups, RejectImagePAC())
    binding_image = type(ap_image)(raw, 0, fixups, RejectImagePAC())
    bus = GOTMemory(payload.read_bytes(), ap, ap_image, ((parsed, image),))
    for region in saved['ram']:
        bus.put(int(region['address'], 16), bytes.fromhex(region['data']))
    abi = worker.handler_adapter.load_abi(artifact_root)
    sites, reads, barriers, maps, allcode = {}, {}, {}, [], {}
    for directory in target_maps:
        receipt = json.loads((directory / 'source-receipt.json').read_text())
        code = {}
        for function in receipt['functions']:
            for address, encoded, mnemonic, operands in function['words']:
                pc, data = int(address, 16), bytes.fromhex(encoded)
                # The retained map also contains other fileset members. Bind
                # their words through the outer cache without exposing RAM.
                if bytes(binding_image.raw_byte(pc + n) for n in range(4)) != data:
                    raise ValueError('target instruction differs at ' + address)
                if pc in allcode and allcode[pc] != data:
                    raise ValueError('overlapping map differs at ' + address)
                code[pc] = data
                word = int.from_bytes(data, 'little')
                if mnemonic in ('pacibsp', 'autibsp', 'retab', 'pacia', 'autia',
                                'pacda', 'autda', 'blraa', 'braa'):
                    sites[pc] = (word, mnemonic)
                if mnemonic == 'mrs' and 'tpidr_el1' in operands:
                    reads[pc] = word
                if mnemonic == 'dmb':
                    barriers[pc] = word
        allcode.update(code)
        maps.append((directory, code))
    bus.code = allcode
    previous = saved['architecture']['ap_thread']
    provider = SeedArchitecture(
        registers={k: int(v, 16) for k, v in previous['registers'].items()},
        requests=list(previous['requests']),
        publications=list(previous['publications']),
        read_sites=reads, barrier_sites=barriers,
        counter_input=saved['initializer']['registry_seed']['counter_input'],
    )
    base = FormatterPAuth(provider, bus, {}, config=lab_profile())
    arch = PermanentPAuth(PoolPAuth(base, lab_apda_profile()), sites)
    arch.events = list(saved['architecture']['events'])
    bus.storage_admissions, bus.vm_relocations = [], []
    old_write, old_read, old_emit = bus.write, bus.read, bus.emit

    def write(address, data):
        missing = [address + n for n in range(len(data))
                   if address + n not in bus.bytes]
        if missing:
            section = next((s for s in parsed['sections']
                            if s['segment'] in ('__DATA', '__DATA_CONST', '__BOOTDATA') and
                            s['va'] <= address < address + len(data) <= s['va'] + s['size']), None)
            if section is not None:
                # Admit destination storage only at a real target store.
                # A preceding read of an absent runtime field still faults.
                for byte in missing:
                    bus.bytes[byte] = 0xCC
                bus.storage_admissions.append(dict(pc=hex(bus.pc), address=hex(address),
                                                   size=len(data), section=section['name']))
        return old_write(address, data)

    fields = vm_map_fixup_fields()

    def read(address, width):
        # These are actual static block literals used by vm_map_init. Their
        # authenticated invoke fields use this Bus's explicit IA context.
        if any(field - 16 <= address < address + width <= field + 24 for field in fields):
            value = bytearray(image.raw_byte(address + n) for n in range(width))
            for field in fields:
                if not (field < address + width and address < field + 8):
                    continue
                record = fixups[field]
                if (record['auth'], record['key'], record['addrdiv'], record['diversity']) != (1, 0, 1, 0):
                    raise ValueError('vm_map_init block invoke contract differs')
                config, key = arch._context(bus.pc, 'APIA')
                pointer = qarma.sign_canonical48(record['target'], field, key['lo'], key['hi'],
                                               algorithm=config['algorithm'], version=config['version'])
                encoded = pointer.to_bytes(8, 'little')
                for byte in range(max(address, field), min(address + width, field + 8)):
                    value[byte - address] = encoded[byte - field]
                bus.vm_relocations.append(dict(pc=hex(bus.pc), field=hex(field),
                                               target=hex(record['target']), modifier=hex(field)))
            result = bytes(value)
            bus.accesses.append(('r', bus.pc, address, width, result.hex()))
            return result
        return old_read(address, width)

    def emit(row):
        if row[0] == 'event' and row[2] == 6:
            if not bus.atomic_active:
                raise ValueError('release without an active target atomic')
            bus.atomic_end()
            bus.events.append(row)
            return True
        return old_emit(row)

    bus.read, bus.write, bus.emit = read, write, emit
    return saved, bus, abi, arch, maps, image


def run(kernel, payload, artifact_root, source_checkpoint, target_maps, output):
    saved, bus, abi, arch, maps, image = prepare(
        kernel, payload, artifact_root, source_checkpoint, target_maps)
    output.mkdir(parents=True, exist_ok=True)
    meta = saved['initializer'].get('registry_vm')
    if meta is None:
        if saved['frame']['pc'] != hex(B + 0x80859E0):
            raise ValueError('own retained permanent allocator boundary required')
        inputs = []
        for row in producer_static_storage():
            address, size = row['base'], row['size']
            if any(address + n in bus.bytes for n in range(size)):
                raise ValueError('early VM producer storage already partly populated')
            value = image.read(address, size)
            bus.put(address, value)
            inputs.append(dict(address=hex(address), size=size, source=row['purpose'],
                               source_kind='own target initial image storage'))
        if any(STACK + n in bus.bytes for n in range(STACK_SIZE)):
            raise ValueError('explicit initializer stack overlaps retained RAM')
        bus.put(STACK, b'\xCC' * STACK_SIZE)
        frame = abi.Frame()
        frame.x[:] = [0x100 + n for n in range(31)]
        C.memset(C.addressof(frame.q), 0xA5, C.sizeof(frame.q))
        meta = dict(phase=0, paused_allocator_frame=saved['frame'], stages=[], inputs=inputs,
                    contract='explicit full early VM function ABI on ANE Bus; enclosing physical bootstrap pending')
    else:
        frame = load_frame(abi, saved)
    entries = (STEAL_ENTRY, MAP_INIT_ENTRY)
    while meta['phase'] < len(entries):
        phase = meta['phase']
        if not meta.get('active'):
            call = function_abi(entries[phase], STACK, STACK_SIZE, RETURN)
            frame.pc, frame.sp, frame.x[30] = call['pc'], call['sp'], call['x30']
            frame.error = frame.detail = 0
        initial, begin = frame_json(frame), len(bus.accesses)
        result = run_maps(bus, arch, frame, abi, maps, boundary=RETURN)
        meta['stages'].append(dict(phase=phase, initial_frame=initial, final_frame=frame_json(frame),
                                   access_begin=begin, access_end=len(bus.accesses), result=result))
        meta['active'] = bool(frame.error or frame.pc != RETURN)
        if meta['active']:
            break
        meta['phase'] += 1
    cp = worker.checkpoint(frame, arch.provider, bus)
    cp['architecture'] = dict(arch.report(), ap_thread=dict(
        registers={k: hex(v) for k, v in arch.provider.registers.items()},
        requests=arch.provider.requests, publications=arch.provider.publications))
    cp['initializer'] = dict(saved['initializer'], registry_vm=meta,
                             source_checkpoint=os.path.relpath(source_checkpoint, output))
    with gzip.open(output / 'checkpoint.json.gz', 'wt') as stream:
        json.dump(cp, stream, separators=(',', ':'))
    with gzip.open(output / 'effects.json.gz', 'wt') as stream:
        json.dump(dict(accesses=bus.accesses, events=bus.events, admissions=bus.storage_admissions,
                       relocations=bus.vm_relocations), stream, separators=(',', ':'))
    report = dict(pc=hex(frame.pc), error=int(frame.error), detail=hex(frame.detail),
                  completed_early_vm_functions=meta['phase'], allocator_resumed=False,
                  paused_allocator_pc=meta['paused_allocator_frame']['pc'],
                  preemption=int.from_bytes(bus.read(THREAD + 0x1A8, 4), 'little'),
                  SMR_sequence=int.from_bytes(bus.read(SMR + 32, 8), 'little'),
                  VM_RAM_imported=False, stages=meta['stages'])
    (output / 'result.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'stages'}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'payload', 'artifact-root', 'source-checkpoint', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--target-maps', type=Path, action='append', required=True)
    run(**vars(parser.parse_args()))
