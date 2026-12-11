"""Real H16 NID-pool initialization/allocation on the retained task-method Bus.

The input resource pool and heap are explicit finite caller state. The NID
ready list, object associations and descriptor NID are target-produced.
"""
import argparse
import ctypes as C
import inspect
import json
import os
from pathlib import Path
import task_slot_producer as slots

OBJECT = slots.OBJECT
HEAP, MUTEX, BLOCK = 0x75040000, 0x75041000, 0x75042000
THREAD, REGISTRY, DESCRIPTOR, RESOURCES = 0x75045000, 0x75046000, 0x75047000, 0x75048000
STACK, RETURN = 0x75050000, 0x75070000
WINDOWS = (
    (0x6e734, 0x6e73c), (0x6e95c, 0x6e984),
    (0x229dc, 0x22a40), (0x203d8, 0x20660), (0x207e4, 0x20870), (0x22c64, 0x22d20),
    (0x940b4, 0x94138), (0x93ac8, 0x93b4c),
    (0x9a210, 0x9a318), (0x9a32c, 0x9a4bc),
    (0x9baa8, 0x9bb28), (0x9b964, 0x9b990), (0x9c334, 0x9c350),
    (0x77704, 0x77818), (0x76ec8, 0x76f24),
    (0x9c040, 0x9c150), (0x9bf28, 0x9bf84), (0x968a4, 0x96900), (0x9b648, 0x9b660),
    (0xa51d0, 0xa51d8), (0xa5680, 0xa568c), (0xa563c, 0xa5654),
    (0xa56f8, 0xa5704), (0xa54a4, 0xa54ac), (0xa5068, 0xa5070), (0xa5ae0, 0xa5af4),
    (0x34a70, 0x34a98), (0x3464c, 0x347dc), (0x343dc, 0x34400),
    (0x34478, 0x34594), (0x340c4, 0x341a4), (0x347dc, 0x34894),
    (0x34960, 0x34964), (0x9a5d4, 0x9a68c), (0x99ed4, 0x99f64))
WINDOWS += ((0x9a97c, 0x9aaac), (0xa5600, 0xa560c), (0xa5674, 0xa5680),
            (0xa57b0, 0xa57c4), (0xa5368, 0xa5380), (0xa5038, 0xa5044),
            (0xa51e4, 0xa51f4), (0xa58c0, 0xa58c8), (0xa5120, 0xa512c))
WINDOWS += ((0x9a83c, 0x9a890),)


def build(payload, artifact_root, base_map, output):
    from capstone import Cs, CS_ARCH_ARM64
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from program_variant_build import build as core
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    words = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
        for a, z in WINDOWS
        for i in Cs(CS_ARCH_ARM64, 0).disasm(read_va(raw, parsed['segments'], a, z-a), a)]
    expected = {0x6e964: ['mov', 'w1, #0x3f'],
                0x6e970: ['str', 'x0, [x19, #0x1fe8]'],
                0x6e97c: ['str', 'x0, [x19, #0x1ff0]'],
                0x76f0c: ['bl', '#0x77704'],
                0x76f14: ['str', 'w0, [x19, #0x420]']}
    decoded = {int(w[0], 16): w[2:] for w in words}
    assert all(decoded[pc] == value for pc, value in expected.items())
    (output/'map-input.json').write_text(json.dumps(dict(words=words), indent=2)+'\n')
    core(payload, artifact_root, base_map, output/'map-input.json', output/'map', windows=WINDOWS)


def restore(payload, artifact_root, source_checkpoint, base_map, map_directory):
    from machine import WorkerState
    saved = json.loads(source_checkpoint.read_text())
    bus, _, abi = slots.runtime(payload, artifact_root, base_map)
    # Restore exactly the already passed task-method RAM, including its two
    # pending producer stacks. No old method or constructor is reexecuted.
    bus.bytes = {}
    for row in saved['initial_ram']+saved['ram_overlay']:
        bus.put(int(row['address'], 16), bytes.fromhex(row['data']))
    old = dict(bus.bytes)
    arch = WorkerState(sp_el0=STACK+0xff00, sp_el1=0, daif=0,
        tpidrro_el0=0, cpacr_el1=0, fpsr=0, fpcr=0)
    arch.events, arch.format_sites = [], {}
    receipt = json.loads((map_directory/'source-receipt.json').read_text())
    code = {int(w[0], 16): bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    overlap = set(code)&set(bus.code)
    assert all(code[pc] == bus.code[pc] for pc in overlap)
    maps = [(map_directory, code), (base_map, dict(bus.code))]
    bus.code.update(code)
    original_write = bus.write
    def write(address, data):
        if HEAP <= address and address+len(data) <= STACK+0x10000:
            for n in range(len(data)):
                bus.bytes.setdefault(address+n, 0xcc)
        return original_write(address, data)
    bus.write = write
    inputs = []
    def put(address, data, why):
        assert all(address+n not in old for n in range(len(data)))
        bus.put(address, data)
        inputs.append(dict(address=hex(address), data=data.hex(), source=why))
    def field(address, value, width=8):
        put(address, value.to_bytes(width, 'little'), 'finite upstream heap/resource/thread ABI')
    put(HEAP, bytes(0x100), 'finite serialized heap metadata storage')
    put(BLOCK, b'\xcc'*0x2008, 'one finite heap free block; target chooses/splits allocations')
    put(MUTEX, bytes(0x18), 'one upstream free/unowned mutex resource')
    put(THREAD, bytes(0x50), 'finite current thread ABI')
    put(REGISTRY, bytes(0x10), 'two-entry current-thread registry ABI')
    put(RESOURCES, bytes(0x220), 'finite upstream mutex resource pool/free queue')
    put(STACK, b'\xcc'*0x10000, 'new independent method stacks')
    for address, value, width in (
        (0x50a408, HEAP, 8), (0x50a418, 0, 8), (0xd9e28, THREAD, 8),
        (0x50ae18, 2, 4), (0x50ae10, REGISTRY, 8), (0x50a500, 0, 8),
        (0x50a5a0, 0, 4),
        (HEAP+0x90, BLOCK, 8), (BLOCK, 0x2001, 8),
        (BLOCK+8, 0, 8), (BLOCK+0x10, 0, 8),
        (BLOCK+0x1ff8, 0x2000, 8), (BLOCK+0x2000, 2, 8),
        (THREAD+0x10, 1, 8), (REGISTRY+8, THREAD, 8),
        (0x508758, RESOURCES, 8), (RESOURCES+0x40, 1, 4),
        (RESOURCES+0x50, RESOURCES+0x100, 8),
        (RESOURCES+0x100, 2, 4), (RESOURCES+0x108, 8, 8),
        (RESOURCES+0x114, 1, 4), (RESOURCES+0x118, RESOURCES+0x200, 8)):
        field(address, value, width)
    put(RESOURCES+0x200, b'\x01'+MUTEX.to_bytes(8, 'little'), 'one actual free resource identity in queue')
    # Only this field is intentionally absent from the new parsed descriptor:
    # target 76f14 must produce it before its complete record can be copied.
    metadata = bytearray((n*13+7)&255 for n in range(0x488))
    for offset in (0x238, 0x240, 0x260):
        metadata[offset:offset+8] = bytes(8)
    metadata[0x230:0x234] = bytes(4)
    metadata[0x410:0x414] = (3).to_bytes(4, 'little')
    put(DESCRIPTOR, metadata[:0x420], 'native parsed-descriptor ABI; NID field excluded')
    put(DESCRIPTOR+0x424, metadata[0x424:], 'native parsed-descriptor tail ABI')
    assert all(DESCRIPTOR+0x420+n not in bus.bytes for n in range(4))
    assert all(OBJECT+0x1fe8+n not in bus.bytes for n in range(16))
    return saved, bus, arch, abi, maps, inputs


def original_with_daif(bus, arch, initial, ram, final, expected, accesses, daif):
    """Reuse the original UC comparison with the retained interrupt mask."""
    from program_variant import original_check
    source = inspect.getsource(original_check)
    source = source.replace('accesses):', 'accesses, initial_daif):', 1)
    before = "int(initial_frame['nzcv'], 16) << 28 | 4)"
    assert before in source
    source = source.replace(before, "int(initial_frame['nzcv'], 16) << 28 | 4 | initial_daif)")
    namespace = dict(original_check.__globals__)
    exec(compile(source, __file__+':existing-Unicorn-with-retained-DAIF', 'exec'), namespace)
    result = namespace['original_check'](bus, arch, initial, ram, final, expected, accesses, daif)
    result['architecture'] = 'original Unicorn DAIF instructions; saved initial DAIF='+hex(daif)
    return result


def run(payload, artifact_root, source_checkpoint, base_map, output, resume=False):
    from check_accounting import load_frame
    from initializer_got_runtime import run_maps
    from initializer_registry_thread import frame_json
    from program_variant import original_check
    from target_task import pack_overlay
    saved, bus, arch, abi, maps, inputs = restore(
        payload, artifact_root, source_checkpoint, base_map, output/'map')
    stages = json.loads((output/'trace.json').read_text()) if resume else []
    cached = {row['label']: row for row in stages}
    if resume:
        current = json.loads((output/'checkpoint.json').read_text())
        bus.bytes = {}
        for row in current['ram_overlay']:
            bus.put(int(row['address'], 16), bytes.fromhex(row['data']))
        for row in inputs:
            address, data = int(row['address'], 16), bytes.fromhex(row['data'])
            if all(address+n not in bus.bytes for n in range(len(data))):
                bus.put(address, data)
        arch.daif = int(stages[-1]['final_DAIF'], 16)
    def read(a, n=8):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)), 'little')
    def frame(pc, stack_offset=0xff00):
        return slots.frame(abi, pc, stack=STACK+stack_offset)
    def stage(label, f, boundary=None, allow_stop=False):
        if label in cached:
            previous = cached[label]
            restored = load_frame(abi, dict(frame=previous['final_frame']))
            C.memmove(C.addressof(f), C.addressof(restored), C.sizeof(f))
            if f.pc == boundary:
                return f
        initial, ram, daif = frame_json(f), dict(bus.bytes), arch.daif
        bus.accesses = []
        result = run_maps(bus, arch, f, abi, maps, boundary=boundary)
        final, accesses = frame_json(f), list(bus.accesses)
        (output/'last-stage.json').write_text(json.dumps(dict(label=label,
            initial_frame=initial, final_frame=final, result=result,
            accesses=accesses, failed_beat=getattr(bus, 'failed_beat', None)), indent=2)+'\n')
        oracle = original_with_daif(bus, arch, initial, ram, final, dict(bus.bytes), accesses, daif)
        stages.append(dict(label=label, initial_frame=initial, final_frame=final,
            accesses=accesses, result=result, oracle=oracle, initial_DAIF=hex(daif), final_DAIF=hex(arch.daif)))
        (output/'trace.json').write_text(json.dumps(stages, indent=2)+'\n')
        (output/'checkpoint.json').write_text(json.dumps(dict(schema=1,
            source_checkpoint=os.path.relpath(source_checkpoint, output), reference_kind='checkpoint-relative',
            frame=final, inherited_paused_producers=saved['paused_producers'],
            new_inputs=inputs, ram_overlay=pack_overlay({}, bus.bytes),
            stages_completed=len(stages), full_native_submit_completed=False), indent=2)+'\n')
        if f.error and not allow_stop:
            raise RuntimeError((label, result, final['pc'], int(f.error), hex(f.detail), getattr(bus, 'failed_beat', None)))
        return f
    ctor = frame(0x6e734)
    ctor.x[19] = OBJECT
    stage('actual resource-global address producer', ctor, 0x6e73c)
    ctor.pc = 0x6e95c
    stage('actual NID-pool allocation/constructor and mutex-resource association', ctor, 0x6e984)
    pool, mutex = read(OBJECT+0x1fe8), read(OBJECT+0x1ff0)
    assert mutex == MUTEX and read(pool+0x40) == 0x3f
    initialization = output/'pool-initialization.json'
    if resume and initialization.exists():
        cells = [int(a, 16) for a in json.loads(initialization.read_text())['cells']]
    else:
        assert read(pool+0x30) == 0x3f and read(pool+0x38) == 0
        cells, cursor = [], read(pool+0x20)
        while cursor:
            cells.append(cursor)
            cursor = read(cursor)
            assert len(cells) <= 0x3f
        assert len(cells) == 0x3f and cells[-1] == read(pool+0x28)
        assert [read(c+8) for c in cells] == list(range(1, 0x40))
        initialization.write_text(json.dumps(dict(pool=hex(pool), capacity=0x3f,
            cells=[hex(a) for a in cells], ready_values=list(range(1, 0x40))), indent=2)+'\n')
    reserve = frame(slots.RESERVE, 0xdf00)
    reserve.x[0], reserve.x[1] = OBJECT, 3
    stage('new queue3 reservation consumes existing empty state', reserve, slots.RETURN)
    slot = int(reserve.x[0])
    assert slot == 0
    allocate = frame(0x76ec8, 0xbf00)
    allocate.x[0], allocate.x[1], allocate.x[2], allocate.x[3] = OBJECT, 3, slot, DESCRIPTOR
    stage('native 77704 NID allocation ->76f14 descriptor publication', allocate, 0x76f20)
    nid = read(DESCRIPTOR+0x420, 4)
    assert nid == 1 and read(pool+0x30) == 0x3e and read(pool+0x38) == 1
    assert read(pool+0x20) == cells[1] and read(pool+0x18) == cells[0]
    assert read(MUTEX) == 0
    stage('strict native command backing read after produced NID', allocate, allow_stop=True)
    assert allocate.error == 1 and allocate.pc == 0x76f20
    assert allocate.detail == OBJECT+0x1ff8
    publish = frame(slots.PUBLISH, 0x9f00)
    publish.x[0], publish.x[1], publish.x[2], publish.x[3] = OBJECT, DESCRIPTOR, slot, 0
    # This named clock-return ABI is retained from the completed task method
    # component. Execute no old clock probe or old NID2d/2e case.
    stage('new descriptor publication entry to established clock call', publish, slots.CLOCK)
    publish.pc, publish.x[0] = 0x4352c, 0x23450000
    stage('explicit clock-return ABI -> newly allocated NID slot publication', publish, slots.COPY_DONE)
    base = OBJECT+3*0x910+slot*0x488
    assert read(base+0x2458, 4) == nid
    event = frame(slots.HEADER, 0x7f00)
    event.x[12] = nid
    stage('native H16 event header from newly allocated NID', event, 0x787fc)
    header = int(event.x[14])
    event.pc, event.x[0], event.x[1], event.x[2] = slots.EVENT, OBJECT, header, 0x456789abcdef0123
    stage('event resolves genuinely allocated NID through newly published slot', event, slots.RETURN)
    assert event.x[0] == 3 and read(base+0x2290) == 0x456789abcdef0123
    report = dict(status='PASS', source_checkpoint=str(source_checkpoint),
        actual_NID=hex(nid), pool_capacity=0x3f, ready_count=read(pool+0x30), outstanding=read(pool+0x38),
        original_NID_writer='0x76f14', descriptor_NID_address=hex(DESCRIPTOR+0x420),
        qid=3, slot=slot, slot_NID_address=hex(base+0x2458), event_header=hex(header),
        event_state_address=hex(base+0x2290), event_state=hex(read(base+0x2290)),
        new_original_instructions=sum(s['oracle']['instructions'] for s in stages),
        pool=hex(pool), mutex=hex(mutex), new_NID_input_bytes=0,
        native_method_Bus_reused=True, old_1062_cases_executed=0,
        parsed_descriptor_ABI=True, clock_return_ABI='0x23450000 at4352c',
        full_native_submit_completed=False, pending_NID_submit_frame=frame_json(allocate),
        pending_slot_publish_frame=frame_json(publish),
        strict_command_backing=dict(pc='0x76f20', address=hex(OBJECT+0x1ff8), width=8))
    (output/'checkpoint.json').write_text(json.dumps(dict(schema=1,
        source_checkpoint=os.path.relpath(source_checkpoint, output), reference_kind='checkpoint-relative',
        frame=frame_json(event), initializer_frame=frame_json(ctor),
        pending_NID_submit_frame=frame_json(allocate), pending_slot_publish_frame=frame_json(publish),
        strict_command_backing=report['strict_command_backing'],
        inherited_paused_producers=saved['paused_producers'], new_inputs=inputs,
        ram_overlay=pack_overlay({}, bus.bytes), full_native_submit_completed=False), indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if not k.startswith('pending_')}))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('payload', 'artifact-root', 'source-checkpoint', 'base-map', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--resume', action='store_true')
    a = vars(p.parse_args())
    a['output'].mkdir(parents=True, exist_ok=True)
    build(a['payload'], a['artifact_root'], a['base_map'], a['output'])
    run(**a)
