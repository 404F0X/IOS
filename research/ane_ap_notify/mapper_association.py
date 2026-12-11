"""Target-native secondary IOMapper publisher and retained-Bus gate probe.

The real start() caller must produce X20/provider before resume_publisher().
The diagnostic probe executes only its first LDRB, on the retained DMA Bus;
it never supplies a provider, mapper result, live flag, or allocator output.
"""
import ctypes as C
import json
from pathlib import Path
import sys

SENDER = Path(__file__).resolve().parents[1] / 'ane_sender'
for directory in ('ane', 'ane_worker'):
    sys.path.insert(0, str(SENDER.parent / directory))
sys.path.insert(0, str(SENDER))

B = 0xfffffe0000000000
GATE, PUBLISH, MAPPER = B+0x8eb4d30, B+0x8eb4d44, B+0x8658ae0
WINDOWS = ((GATE, B+0x8eb4d4c), (MAPPER, B+0x8658b24))


def discover(kernel, artifact_root, output):
    """Read exact target words, including the provider/index/store dataflow."""
    import bisect
    from capstone import Cs, CS_ARCH_ARM64
    from initializer_got import loader
    from initializer_registry_discover import kernel_functions, original
    raw, outer, ap, _, _ = loader(kernel, artifact_root)
    inner, starts = kernel_functions(raw, outer)
    decoder = Cs(CS_ARCH_ARM64, 0)
    windows = dict(
        start_provider=(ap, B+0x8eb30c4, B+0x8eb30cc),
        config_call=(ap, B+0x8eb3160, B+0x8eb3170),
        config_allocation=(ap, B+0x8eb21f0, B+0x8eb2208),
        flag_producer=(ap, B+0x8eb22bc, B+0x8eb2304),
        primary_mapper=(ap, B+0x8eb4a48, B+0x8eb4a5c),
        secondary_mapper=(ap, WINDOWS[0][0], WINDOWS[0][1]),
        mapper_service_prefix=(inner, WINDOWS[1][0], WINDOWS[1][1]),
        dma_selector=(ap, B+0x8ea7ba4, B+0x8ea7bb4),
        alternate_pool=(ap, B+0x8ea7c58, B+0x8ea7c5c))
    rows = {}
    for name, (parsed, start, end) in windows.items():
        rows[name] = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
            for i in decoder.disasm(original(raw, parsed, start, end-start), start)]
        assert len(rows[name])*4 == end-start
    expected = {
        B+0x8eb30c4: ('mov', 'x20, x1'),
        B+0x8eb21fc: ('bl', '#0xfffffe00085ed560'),
        B+0x8eb22fc: ('strb', 'w8, [x19, #0x11c]'),
        B+0x8eb4a4c: ('mov', 'w1, #0'),
        B+0x8eb4a50: ('bl', '#0xfffffe0008658ae0'),
        B+0x8eb4a54: ('str', 'x0, [x19, #0x358]'),
        GATE: ('ldrb', 'w8, [x19, #0x11c]'),
        GATE+4: ('cbz', 'w8, #0xfffffe0008eb4f38'),
        GATE+8: ('mov', 'x0, x20'),
        GATE+12: ('mov', 'w1, #1'),
        GATE+16: ('bl', '#0xfffffe0008658ae0'),
        PUBLISH: ('str', 'x0, [x19, #0x360]'),
        B+0x8658b18: ('ldr', 'x16, [x0]'),
        B+0x8ea7ba4: ('ldr', 'x8, [x19, #0x360]'),
        B+0x8ea7ba8: ('cmp', 'x8, x22'),
        B+0x8ea7bac: ('b.eq', '#0xfffffe0008ea7c58'),
        B+0x8ea7bb0: ('ldr', 'x0, [x19, #0x368]'),
        B+0x8ea7c58: ('ldr', 'x0, [x19, #0x370]')}
    decoded = {int(w[0], 16): tuple(w[2:]) for block in rows.values() for w in block}
    assert all(decoded[pc] == value for pc, value in expected.items())
    position = bisect.bisect_right(starts, MAPPER)
    assert starts[position-1] == MAPPER
    # Preserve the complete original service for the subsequent continuation,
    # even though this map stops before AUTDA needs a real data-key context.
    full = original(raw, inner, MAPPER, starts[position]-MAPPER)
    service = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
               for i in decoder.disasm(full, MAPPER)]
    words = rows['secondary_mapper'] + rows['mapper_service_prefix']
    result = dict(words=words, target_windows=rows, mapper_service=service,
        mapper_service_end=hex(starts[position]),
        binding='start X1 -> X20 provider; copyMapperForDeviceWithIndex(provider,1) -> driver+360',
        primary_binding='index0 -> driver+358',
        next_architecture_dependency='AUTDA at 8658b24 requires actual APDA context after the real provider vptr load',
        public_source='sources/xnu-xnu-10063.141.1/iokit/Kernel/IOMapper.cpp:173-239; semantic baseline, target is a different build')
    (output/'discovery.json').write_text(json.dumps(result, indent=2)+'\n')
    (output/'target.asm').write_text('\n\n'.join(name+'\n'+'\n'.join(' '.join(w) for w in block)
        for name, block in rows.items())+'\n')
    return result


def restore(kernel, payload, artifact_root, dma_checkpoint, allocator_checkpoint, map_directory):
    """Restore the retained driver Bus and its original paused config Frame."""
    from program_variant import prepare
    from initializer_got_runtime import load_frame
    dma = json.loads(dma_checkpoint.read_text())
    assert dma['reference_kind'] == 'checkpoint-relative'
    source_path = (dma_checkpoint.parent/dma['source_checkpoint']).resolve()
    config_path = (dma_checkpoint.parent/dma['config_checkpoint']).resolve()
    source, bus, abi, arch, maps, driver = prepare(
        kernel, payload, artifact_root, source_path, map_directory)
    config = json.loads(config_path.read_text())
    allocator = json.loads(allocator_checkpoint.read_text())
    assert config['source_reference_kind'] == 'checkpoint-relative'
    assert (config_path.parent/config['source_checkpoint']).resolve() == source_path
    assert config['paused_DMA_frame'] == source['frame']
    assert dma['paused_configuration_frame'] == config['frame']
    assert config['frame']['pc'] == hex(B+0x85ed560)
    assert allocator['source_reference_kind'] == 'checkpoint-relative'
    assert (allocator_checkpoint.parent/allocator['source_checkpoint']).resolve() == config_path
    assert (allocator_checkpoint.parent/allocator['original_source']).resolve() == source_path
    assert allocator['paused_DMA_frame'] == source['frame']
    assert allocator['frame']['pc'] == hex(B+0x8026c88)
    for row in config['ram_overlay'] + allocator['ram_overlay'] + dma['ram_overlay']:
        bus.put(int(row['address'], 16), bytes.fromhex(row['data']))
    frame = load_frame(abi, dma)
    assert frame.pc == B+0x8ea7ba4 and frame.x[19] == driver
    return dma, config, allocator, bus, abi, arch, maps, frame, driver


def resume_publisher(bus, arch, frame, abi, maps, *, driver):
    """Resume a real start() Frame at its secondary-mapper gate.

    X20 is the actual caller's provider, set at start+30c4. The caller must
    retain that original Frame and the Bus on which config/IORegistry run.
    No association is written until target IOMapper code has really returned.
    The bounded service prefix stops before any unsupported AUTDA operation.
    """
    from initializer_got_runtime import run_maps
    if frame.pc != GATE or frame.x[19] != driver:
        raise ValueError('actual start() caller Frame at mapper gate required')
    return run_maps(bus, arch, frame, abi, maps)


def probe_gate(bus, abi, arch, maps, dma_frame, driver):
    """One-instruction diagnostic; no provider/caller continuation is claimed."""
    from initializer_got_runtime import run_maps
    from initializer_registry_thread import frame_json
    frame = abi.Frame()
    C.memmove(C.addressof(frame), C.addressof(dma_frame), C.sizeof(frame))
    frame.pc, frame.error, frame.detail = GATE, 0, 0
    assert frame.x[19] == driver
    before, memory = frame_json(frame), dict(bus.bytes)
    bus.accesses = []
    result = run_maps(bus, arch, frame, abi, maps, boundary=GATE+4)
    assert frame.error == 1 and frame.pc == GATE and frame.detail == driver+0x11c
    assert bus.accesses == [('fault', GATE, driver+0x11c, 1)]
    assert bus.bytes == memory
    after = frame_json(frame)
    assert {k:v for k,v in before.items() if k not in ('error','detail')} == {
        k:v for k,v in after.items() if k not in ('error','detail')}
    return dict(initial_frame=before, final_frame=after, result=result,
                accesses=list(bus.accesses), diagnostic_single_instruction_ABI=True)
