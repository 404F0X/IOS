"""Run target nameMatching on the saved config Bus, then its real caller.

The accepted sensor-table prefix is restored. Fresh dictionary/symbol
constructors execute on the very same memory dictionary under the caller's AP
LAB keys. No completed matching object or other component RAM is imported.
"""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess

import config_finish as config
from matching_service_unified import create_matching_dictionary, frame_from_ane, frame_to_ane
from metaclass_continuation import prepare_symbol_metaclass
from target_task import pack_overlay


def save(path, value):
    encoded = json.dumps(value, separators=(',', ':')).encode()
    if path.suffix == '.gz':
        with gzip.open(path, 'wb') as stream:
            stream.write(encoded)
    else:
        path.write_bytes(encoded+b'\n')


def unpack(rows):
    return {int(row['address'], 16)+j: v for row in rows
            for j, v in enumerate(bytes.fromhex(row['data']))}


def load_checkpoint(path):
    """Restore this caller's exact byte state and all pending native Frames.

    This is a host-only operation. The returned compact Frame may be loaded by
    initializer_got_runtime.load_frame after binding the accepted config map.
    """
    path = Path(path)
    with gzip.open(path, 'rt') as stream:
        saved = json.load(stream)
    spec = saved['memory']
    assert spec['kind'] == 'checkpoint-relative'
    with gzip.open(path.parent/spec['base'], 'rt') as stream:
        initial = json.load(stream)
    memory = unpack(initial['ram_overlay'])
    memory.update(unpack(spec['ram_overlay']))
    frame = dict(saved['frame'], error=saved['error'], detail=saved['detail'])
    return saved, memory, frame


def load_bus(kernel, payload, artifacts, q, output):
    from initializer_got_runtime import load_frame
    from initializer_registry_thread import frame_json
    original = json.loads((q/'ane-config-finish/stages.json').read_text())[0]
    assert original['oracle']['instructions'] == 24
    assert original['final_frame']['pc'] == hex(config.NAME_MATCHING)
    config.build(kernel, payload, artifacts, q/'ane-target-task/dma-map', output)
    dma, native_config, allocator, bus, abi, arch, maps, dma_frame, driver = config.association.restore(
        kernel, payload, artifacts, q/'ane-target-task/dma-checkpoint.json',
        q/'ane-program-variant/allocator/checkpoint.json', output/'map')
    bus.bytes = unpack(original['final_RAM'])
    receipt = json.loads((output/'map/source-receipt.json').read_text())
    arch.format_sites.update({int(w[0], 16):
        (int.from_bytes(bytes.fromhex(w[1]), 'little'), w[2])
        for f in receipt['functions'] for w in f['words'] if w[2] in ('pacibsp', 'retab')})
    frame = load_frame(abi, {'frame': original['final_frame']})
    frame.error = frame.detail = 0
    pending = dict(native_configuration=native_config['frame'], native_allocator=allocator,
        DMA=frame_json(dma_frame),
        sources=['../ane-target-task/dma-checkpoint.json',
                 '../ane-program-variant/allocator/checkpoint.json'])
    return bus, abi, arch, maps, frame, driver, pending


def run(kernel, payload, artifacts, q, output):
    from initializer_got_runtime import run_maps, load_frame
    from initializer_registry_thread import frame_json
    output.mkdir(parents=True, exist_ok=True)
    assert not (output/'checks.json').exists(), 'completed new-input result exists'
    save(output/'experiment.json', dict(
        hypothesis='actual nameMatching constructors can run on the accepted config Bus under its AP keys; the real caller publishes the returned dictionary at driver+388',
        expected='same memory identity, target-created matching objects, real original caller store, independent C/Unicorn suffix agreement and retained driver-vptr stop',
        reject='import prior matching RAM, re-sign old objects, patch driver vptr, resume native allocator as completed, or rerun accepted24/169/922 inputs',
        source_prefix='../ane-config-finish/stages.json[0]',
        serialization='one full initial checkpoint; self-describing deltas per stage'))
    bus, abi, arch, maps, frame, driver, pending = load_bus(kernel, payload, artifacts, q, output)
    initial = dict(bus.bytes)
    save(output/'initial-bus.json.gz', dict(frame=frame_json(frame),
        ram_overlay=pack_overlay({}, initial), pending_native_frames=pending,
        provenance='accepted sensor-table prefix of this same ANE config Bus; no target reexecution'))

    def snapshot(memory):
        assert memory is bus.bytes
        return dict(kind='checkpoint-relative', base='../initial-bus.json.gz',
            ram_overlay=pack_overlay(initial, memory))

    metaclass = prepare_symbol_metaclass(kernel=kernel, results_root=q,
        memory=bus.bytes, output=q/'ane-metaclass-continuation', memory_snapshot=snapshot)
    assert metaclass['state'].memory is bus.bytes
    assert metaclass['frame']['pc'] == config.B+0x85c03e4
    pending['symbol_metaclass'] = dict(frame=metaclass['frame'],
        native_frames=metaclass['native_frames'],
        source='../ane-metaclass-continuation/checkpoint.json.gz',
        missing='OSSymbol_zone; static constructor remains paused')

    # Keep the initial base-vptr dispatch failure as its own diagnostic. The
    # target-produced derived vptr is a new actual input to this factory call.
    factory_out = output/'factory-derived-meta'
    factory_out.mkdir(exist_ok=True)
    save(factory_out/'experiment.json', dict(
        hypothesis='construct a new nameMatching dictionary directly in the caller-owned memory under unified AP keys',
        input_frame=frame_json(frame), native_services='strict allocator/intern/metaclass stops retained',
        input_RAM='../initial-bus.json.gz', copied_old_matching_RAM=False))
    entry = frame_from_ane(frame_json(frame))
    engine = create_matching_dictionary(kernel=kernel, results_root=q, output=factory_out,
        memory=bus.bytes, caller_frame=entry,
        caller_stack_ranges=[(entry['sp']-0x1000, entry['sp'])], memory_snapshot=snapshot)
    assert engine.memory is bus.bytes and engine.frame['pc'] == entry['x'][30]
    assert engine.frame['sp'] == entry['sp'] and engine.frame['x'][19:30] == entry['x'][19:30]
    save(output/'factory-return.json.gz', dict(frame=frame_to_ane(engine.frame),
        memory=snapshot(bus.bytes), profile=engine.profile))
    frame = load_frame(abi, {'frame': frame_to_ane(engine.frame)})
    before, ram = frame_json(frame), dict(bus.bytes)
    bus.accesses = []
    target_path = output/'suffix-target.json.gz'
    if target_path.exists():
        with gzip.open(target_path, 'rb') as stream:
            saved = json.load(stream)
        assert saved['initial_frame'] == before
        for row in saved['ram_delta']:
            bus.put(int(row['address'], 16), bytes.fromhex(row['data']))
        frame = load_frame(abi, {'frame': saved['final_frame']})
        frame.error, frame.detail = saved['error'], int(saved['detail'], 16)
        accesses, result = saved['accesses'], saved['result']
    else:
        result = run_maps(bus, arch, frame, abi, maps)
        accesses = list(bus.accesses)
        save(target_path, dict(initial_frame=before, final_frame=frame_json(frame),
            error=int(frame.error), detail=hex(frame.detail), accesses=accesses, result=result,
            ram_delta=pack_overlay(ram, bus.bytes)))
    after = frame_json(frame)
    oracle = config.original(bus, arch, before, ram, after, dict(bus.bytes), accesses)
    assert frame.pc == config.FINISH and frame.error == 1 and frame.detail == driver
    get = lambda a, n: bytes(bus.bytes[a+j] for j in range(n))
    assert int.from_bytes(get(driver+0x388, 8), 'little') == engine.dictionary
    stores = [r for r in accesses if r[0] == 'w' and r[2] == driver+0x388]
    assert len(stores) == 1 and stores[0][1] == config.B+0x8eb228c, stores
    save(output/'suffix-oracle.json', oracle)

    # The real dictionary is read/replaced in this same memory after publication.
    factory_result = engine.validate_new_consumers()
    assert engine.memory is bus.bytes
    def literal(a, n):
        image = next(view for parsed, view in bus.views if any(
            s['va'] <= a and a+n <= s['va']+s['file_size'] for s in parsed['segments']))
        return bytes(image.raw_byte(a+j) for j in range(n))
    constants = b''.join(literal(config.B+a, n) for a, n in
        [(0x73267e0, 16), (0x73267f0, 16), (0x7326800, 16), (0x73265f8, 8)])
    name = literal(config.B+0x731d483, 16).split(b'\0', 1)[0]
    shared = output/'config_matching_model.so'
    subprocess.run(['gcc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
        str(Path(config.__file__).with_suffix('.c')), '-o', str(shared)], check=True)
    library = C.CDLL(str(shared))
    model = library.ane_config_finish
    model.argtypes = [C.c_void_p, C.c_void_p, C.c_uint64, C.c_uint64, C.c_void_p, C.c_char_p]
    driver_c = C.create_string_buffer(bytes(initial.get(driver+j, 0xcc) for j in range(0xe128)), 0xe128)
    table_c = C.create_string_buffer(96)
    assert model(driver_c, table_c, config.TABLE, engine.dictionary, constants, name) == 1
    assert table_c.raw == get(config.TABLE, 96)
    assert driver_c.raw == bytes(bus.bytes.get(driver+j, 0xcc) for j in range(0xe128))
    result = dict(status='PASS', same_bus=True, old_matching_RAM_imported=False,
        target_factory_and_consumers=factory_result['new_retired_instructions'],
        new_caller_instructions=oracle['instructions'], old_cases_reexecuted=0,
        dictionary=hex(engine.dictionary), driver_field=hex(driver+0x388),
        actual_publication_pc=hex(stores[0][1]), profile=engine.profile['label'],
        readable_C='all represented driver bytes and complete96B sensor table; real dictionary/refcounts separately checked',
        metaclass_continuation=metaclass['checks'],
        stop=hex(frame.pc), missing=dict(address=hex(driver), width=8, role='driver vptr'),
        native_configuration_complete=False, native_allocator_and_DMA_frames_retained=True)
    save(output/'checkpoint.json.gz', dict(frame=after, error=int(frame.error), detail=hex(frame.detail),
        memory=dict(kind='checkpoint-relative', base='initial-bus.json.gz',
            ram_overlay=pack_overlay(initial, bus.bytes)),
        profile=engine.profile, pending_native_frames=pending, check=result))
    save(output/'checks.json', result)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'payload', 'artifacts', 'q', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    run(**vars(parser.parse_args()))
