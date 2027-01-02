"""Native H16 NID/TQ state paths plus retained T8132 DMA continuation.

The finite task-method cases own a separate Bus. Linux submit structures are
never delivered to the AP/firmware Bus, and no native DMA address is supplied.
"""
import ctypes as C
import json
import os
from pathlib import Path
import sys

SENDER = Path(__file__).resolve().parents[1] / 'ane_sender'
for directory in ('ane', 'ane_worker'):
    sys.path.insert(0, str(SENDER.parent / directory))
sys.path.insert(0, str(SENDER))

B = 0xfffffe0000000000
EVENT_HEADER = (0x787f4, 0x787fc)
EVENT_METHOD = (0x71540, 0x71618)
NID_LOOKUP = (0x7183c, 0x71ab4)
EVENT_DISPATCH = (0x71c78, 0x71cc0)
OBJECT, STACK, RETURN = 0x74000000, 0x74010000, 0x74020000


def pack_overlay(before, after):
    rows, start, previous, chunk = [], None, None, bytearray()
    for address in sorted(after):
        if before.get(address) == after[address]:
            continue
        if previous is not None and address != previous + 1:
            rows.append(dict(address=hex(start), data=chunk.hex()))
            chunk = bytearray()
        if not chunk:
            start = address
        chunk.append(after[address])
        previous = address
    if chunk:
        rows.append(dict(address=hex(start), data=chunk.hex()))
    return rows


def continue_dma(kernel, payload, artifact_root, source_checkpoint,
                 config_checkpoint, program_map, output):
    """Resume the saved DMA Frame with its source-linked target config overlay."""
    from program_variant import prepare, original_check
    from initializer_got_runtime import run_maps, load_frame
    from initializer_registry_thread import frame_json
    # Select the already recovered complete DMA function only. The larger
    # program map also holds IOSurface code, which this two-image loader does
    # not map. Reuse the existing lifter to build the bounded function map.
    from program_variant_build import build
    discovery = json.loads((program_map.parent / 'discovery.json').read_text())
    function = next(f for f in discovery['functions'] if int(f['entry'], 16) == B + 0x8ea7b0c)
    selected = output / 'dma-source.json'
    selected.write_text(json.dumps(dict(words=function['words']), indent=2) + '\n')
    dma_map = output / 'dma-map'
    build(payload, artifact_root, program_map, selected, dma_map,
          windows=[(int(function['entry'], 16), int(function['end'], 16))])
    saved, bus, abi, arch, maps, driver = prepare(
        kernel, payload, artifact_root, source_checkpoint, dma_map)
    config = json.loads(config_checkpoint.read_text())
    reference = config_checkpoint.parent / config['source_checkpoint']
    if (config['source_reference_kind'] != 'checkpoint-relative'
            or reference.resolve() != source_checkpoint.resolve()
            or config['paused_DMA_frame'] != saved['frame']):
        raise ValueError('config must originate from this same retained DMA Frame/Bus')
    if config['configuration_complete'] or config['consumer_resumed']:
        raise ValueError('expected the still-paused config and consumer boundaries')
    # This is a staged consumer invocation using genuinely produced fields.
    # Retain the independent allocator/config Frame and its unfinished status.
    for row in config['ram_overlay']:
        bus.put(int(row['address'], 16), bytes.fromhex(row['data']))
    frame = load_frame(abi, saved)
    initial, memory = frame_json(frame), dict(bus.bytes)
    bus.accesses = []
    result = run_maps(bus, arch, frame, abi, maps)
    final, accesses, expected = frame_json(frame), list(bus.accesses), dict(bus.bytes)
    oracle = original_check(bus, arch, initial, memory, final, expected, accesses)
    if not frame.error or frame.pc != B + 0x8ea7ba4 or frame.detail != driver + 0x360:
        raise AssertionError(('unexpected actual DMA boundary', result, final))
    if accesses != [('r', B + 0x8ea7b98, driver + 0xe118, 4, 'c0000000'),
                    ('fault', B + 0x8ea7ba4, driver + 0x360, 8)]:
        raise AssertionError(accesses)
    checkpoint = dict(schema=1, source_checkpoint=os.path.relpath(source_checkpoint, output),
        config_checkpoint=os.path.relpath(config_checkpoint, output),
        reference_kind='checkpoint-relative', frame=final, ram_overlay=pack_overlay(memory, expected),
        paused_configuration_frame=config['frame'], configuration_complete=False,
        continuation_contract='staged DMA consumer over same-source actual produced T8132 fields; config allocator still paused',
        required=dict(pc=hex(frame.pc), address=hex(frame.detail), width=8,
                      kind='driver+0x360 IOMapper association, before selecting command pool'),
        native_program_IOVA_produced=False)
    (output / 'dma-checkpoint.json').write_text(json.dumps(checkpoint, indent=2) + '\n')
    (output / 'dma-trace.json').write_text(json.dumps(dict(
        initial_frame=initial, final_frame=final, accesses=accesses, result=result,
        oracle=oracle), indent=2) + '\n')
    return dict(oracle=oracle, entry=initial['pc'], pc=final['pc'],
        variant_read='0xc0', missing_address=hex(frame.detail), width=8,
        target_decision='variant >= c0 now requires driver+0x360 mapper identity before choosing +368 or +370 pool',
        configuration_complete=False, native_program_IOVA_produced=False)


def build_task_map(payload, artifact_root, base_map, output):
    """Use the established core-only lifter; implement no new ISA semantics."""
    from capstone import Cs, CS_ARCH_ARM64
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from program_variant_build import build
    raw = payload.read_bytes()
    segments = macho(raw)['segments']
    cs = Cs(CS_ARCH_ARM64, 0)
    windows = [EVENT_HEADER, EVENT_METHOD, NID_LOOKUP, EVENT_DISPATCH]
    words = []
    for start, end in windows:
        words.extend([[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
            for i in cs.disasm(read_va(raw, segments, start, end-start), start)])
    source = output / 'task-source.json'
    source.write_text(json.dumps(dict(words=words,
        source_file='firmware ./sne/aneEngine/exeLoop/CAneEngineExeLoopH16.cpp',
        layout=dict(queue_count=8, slot_count_per_queue=2,
                    active_flags='object+0x2014+qid*4, low bits select slots',
                    slot_NID='object+0x2458+qid*0x910+slot*0x488')),
        indent=2) + '\n')
    build(payload, artifact_root, base_map, source, output / 'task-map', windows=windows)
    return words


def finite_task_cases(payload, artifact_root, output):
    """Independent explicit event-method ABIs; never modify the native Bus."""
    from check_handler import Memory, NoArchitecture
    from handler_adapter import load_abi, run
    from initializer_registry_thread import frame_json
    from program_variant import original_check
    abi = load_abi(artifact_root)
    receipt = json.loads((output / 'task-map/source-receipt.json').read_text())
    code = {int(w[0], 16): bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    results = []
    for case in ('strict-native-slot-state', 'finite-native-slot-write'):
        bus = Memory(payload.read_bytes())
        bus.storage_admissions, bus.code = [], code
        arch = NoArchitecture()
        arch.events, arch.format_sites = [], {}
        qid, slot, nid, argument = 3, 1, 0x40, 0x123456789abcdef
        put = lambda address, value, width: bus.put(address, value.to_bytes(width, 'little'))
        # Sparse native object fields only: do not zero an entire object.
        for queue in range(4):
            put(OBJECT + 0x2014 + queue * 4, 2 if queue == qid else 0, 1)
        displacement = qid * 0x910 + slot * 0x488
        put(OBJECT + 0x2458 + displacement, nid, 4)
        bus.put(STACK, b'\xcc' * 0x1000)
        if case == 'finite-native-slot-write':
            put(OBJECT + displacement + 0x2278, 0, 8)  # explicit optional observer absent
            put(OBJECT + displacement + 0x2298, 0, 8)  # explicit no follow-on token
            bus.put(OBJECT + displacement + 0x2290, b'\xcc' * 8)
        frame = abi.Frame()
        frame.x[:] = [0x100+n for n in range(31)]
        C.memset(C.addressof(frame.q), 0xa5, C.sizeof(frame.q))
        frame.sp, frame.x[30], frame.pc = STACK + 0xf00, RETURN, EVENT_HEADER[0]
        frame.x[12] = nid
        initial_memory, stages = dict(bus.bytes), []
        def stage(label, boundary=None):
            before, memory = frame_json(frame), dict(bus.bytes)
            bus.accesses = []
            stop = run(bus, arch, frame, artifact_root=artifact_root,
                       map_directory=output / 'task-map', boundary=boundary)
            after, accesses = frame_json(frame), list(bus.accesses)
            oracle = original_check(bus, arch, before, memory, after, dict(bus.bytes), accesses)
            stages.append(dict(label=label, initial_frame=before, final_frame=after,
                               accesses=accesses, stop=stop, oracle=oracle))
        stage('actual H16 event header writer with explicit NID input', EVENT_HEADER[1])
        assert frame.x[14] == 0x1a400000
        # Real method signature: X0 object, X1 native event word, X2 scalar.
        # This is an independent finite call, not an interrupted native caller.
        frame.pc, frame.x[0], frame.x[1], frame.x[2] = EVENT_METHOD[0], OBJECT, frame.x[14], argument
        stage('native header NID extraction -> live slot lookup -> native slot state', RETURN)
        if case == 'strict-native-slot-state':
            assert frame.error == 1 and frame.pc == 0x715c4
            assert frame.detail == OBJECT + displacement + 0x2278
            assert frame.x[20] == nid and frame.x[23] == qid
            result = dict(pc=hex(frame.pc), required_address=hex(frame.detail), width=8,
                          native_resolved_qid=qid, native_resolved_slot=slot)
        else:
            assert frame.error == 0 and frame.pc == RETURN
            written = int.from_bytes(bytes(bus.bytes[OBJECT + displacement + 0x2290+k] for k in range(8)), 'little')
            assert written == argument and frame.x[0] == qid
            result = dict(pc=hex(frame.pc), native_resolved_qid=qid, native_resolved_slot=slot,
                          state_write_address=hex(OBJECT + displacement + 0x2290),
                          state_write_value=hex(written), writer='0x715f4')
        checkpoint = dict(schema=1, independent_finite_method_ABI=True,
            native_bus_modified=False, explicit_inputs='qid3 slot1 active with NID40; finite event scalar; optional observer/token fields only in named write case',
            frame=frame_json(frame), initial_ram=pack_overlay({}, initial_memory),
            ram_overlay=pack_overlay(initial_memory, bus.bytes), result=result)
        (output / (case + '-checkpoint.json')).write_text(json.dumps(checkpoint, indent=2) + '\n')
        (output / (case + '-trace.json')).write_text(json.dumps(stages, indent=2) + '\n')
        results.append(dict(case=case, **result, new_instructions=sum(s['oracle']['instructions'] for s in stages),
                            comparisons='all GPR/SIMD/SP/PC/NZCV, full own RAM and ordered write bytes'))
    return results


def dispatch_saved_header(payload, artifact_root, output):
    """Continue the finite task Bus using the actual native type-1a dispatcher.

    Reuse the already produced event header and completed finite checkpoint.
    Only the new event register-record ABI and its scalar are new inputs.
    """
    from check_handler import Memory, NoArchitecture
    from handler_adapter import load_abi, run
    from initializer_registry_thread import frame_json
    from check_accounting import load_frame
    from program_variant import original_check
    saved = json.loads((output / 'finite-native-slot-write-checkpoint.json').read_text())
    traces = json.loads((output / 'finite-native-slot-write-trace.json').read_text())
    header = int(traces[0]['final_frame']['x'][14], 16)
    bus = Memory(payload.read_bytes())
    for row in saved['initial_ram'] + saved['ram_overlay']:
        bus.put(int(row['address'], 16), bytes.fromhex(row['data']))
    receipt = json.loads((output / 'task-map/source-receipt.json').read_text())
    bus.code = {int(w[0], 16): bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    bus.storage_admissions = []
    arch = NoArchitecture()
    arch.events, arch.format_sites = [], {}
    abi = load_abi(artifact_root)
    frame = load_frame(abi, saved)
    event, scalar = 0x74030000, 0x23456789abcdef01
    put = lambda address, value, width: bus.put(address, value.to_bytes(width, 'little'))
    put(event + 4, header, 4)
    put(event + 0xc, scalar & 0xffffffff, 4)
    put(event + 0x10, scalar >> 32, 4)
    frame.pc, frame.x[20], frame.x[23] = EVENT_DISPATCH[0], OBJECT, event
    before, memory = frame_json(frame), dict(bus.bytes)
    bus.accesses = []
    stop = run(bus, arch, frame, artifact_root=artifact_root,
               map_directory=output / 'task-map', boundary=EVENT_DISPATCH[1])
    after, accesses, expected = frame_json(frame), list(bus.accesses), dict(bus.bytes)
    oracle = original_check(bus, arch, before, memory, after, expected, accesses)
    assert not frame.error and frame.pc == EVENT_DISPATCH[1]
    address = OBJECT + 3*0x910 + 0x488 + 0x2290
    assert int.from_bytes(bytes(bus.bytes[address+k] for k in range(8)), 'little') == scalar
    assert any(r[:4] == ('w', 0x715f4, address, 8) for r in accesses)
    result = dict(case='native-type1a-dispatch-from-saved-header', pc=after['pc'],
        header=hex(header), type='0x1a', native_resolved_qid=3, native_resolved_slot=1,
        state_write_address=hex(address), state_write_value=hex(scalar),
        header_source='finite-native-slot-write-trace.json original H16 writer output, reused',
        register_record_ABI='new finite values at +4 event word, +c/+10 scalar halves; no live MMIO',
        new_instructions=oracle['instructions'], comparisons=oracle['comparisons'])
    (output / 'native-dispatch-checkpoint.json').write_text(json.dumps(dict(
        source_checkpoint='finite-native-slot-write-checkpoint.json',
        reference_kind='checkpoint-relative', independent_finite_method_ABI=True,
        new_record_input=[dict(address=hex(event+4), data=header.to_bytes(4, 'little').hex()),
                          dict(address=hex(event+0xc), data=scalar.to_bytes(8, 'little').hex())],
        frame=after, ram_overlay=pack_overlay(memory, expected), result=result), indent=2) + '\n')
    (output / 'native-dispatch-trace.json').write_text(json.dumps(dict(
        initial_frame=before, final_frame=after, accesses=accesses, stop=stop,
        oracle=oracle), indent=2) + '\n')
    return result
