"""H16 reservation -> native descriptor publication -> event on one method Bus.

Inputs are parsed native 0x488-byte task descriptors and a separately named
clock-read-return ABI. No active slot, NID table, observer or token is supplied
as output RAM. The AP DMA/config/allocator Bus is not loaded by this module.
"""
import ast
import ctypes as C
import json
from pathlib import Path
import sys

RESEARCH = Path(__file__).resolve().parents[1]
for directory in ('ane', 'ane_worker', 'ane_sender'):
    sys.path.insert(0, str(RESEARCH/directory))

OBJECT, DESCRIPTORS, STACK, RETURN = 0x75000000, 0x75010000, 0x75020000, 0x75030000
RESERVE, PUBLISH, CLOCK = 0x76b74, 0x76cbc, 0x4351c
COPY_DONE, EVENT, HEADER = 0x76d70, 0x71540, 0x787f4
WINDOWS = ((RESERVE, 0x76cac), (PUBLISH, COPY_DONE), (CLOCK, 0x43530),
           (0x94660, 0x94718), (0x936d0, 0x93974),
           (EVENT, 0x71618), (0x7183c, 0x71ab4), (HEADER, 0x787fc))


def build(payload, artifact_root, base_map, output):
    from capstone import Cs, CS_ARCH_ARM64
    from ane_inspect import macho
    from ipc_buffer_validation import read_va
    from program_variant_build import build as core
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    cs = Cs(CS_ARCH_ARM64, 0)
    words = []
    for a, z in WINDOWS:
        words.extend([[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
            for i in cs.disasm(read_va(raw, parsed['segments'], a, z-a), a)])
    assertions = {
        0x76c74: ['str', 'w10, [x8, #0x2014]'],
        0x76c8c: ['str', 'w8, [x11, #0x2458]'],
        0x76d34: ['mov', 'w2, #0x488'],
        0x76d40: ['bl', '#0x936d0'],
        0x76d68: ['str', 'x21, [x8, #0x2450]'],
        0x43528: ['ldr', 'x0, [x8]']}
    decoded = {int(w[0], 16): w[2:] for w in words}
    assert all(decoded[pc] == value for pc, value in assertions.items())
    provenance_windows = ((0x73dd8, 0x73dec), (0x73e50, 0x73e60),
                          (0x76f04, 0x76f1c), (0x77704, 0x77750))
    provenance = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
        for a, z in provenance_windows
        for i in cs.disasm(read_va(raw, parsed['segments'], a, z-a), a)]
    discovery = dict(words=words, upstream_words=provenance,
        descriptor_size=0x488, slot_base=0x2038, queue_stride=0x910,
        fields={'0x240': 'observer -> slot+2278', '0x258': 'event state -> slot+2290',
                '0x260': 'token -> slot+2298', '0x410': 'native queue',
                '0x420': 'NID -> slot+2458', '0x418': 'timestamp -> slot+2450'},
        NID_upstream='77704 allocates from manager+1fe8 pool; 76f14 stores returned NID into descriptor+420',
        original_scheduler='73dd8 loads descriptor+410 ->76b74; 73e50..5c supplies descriptor and returned slot ->76cbc')
    source = output/'discovery.json'
    source.write_text(json.dumps(discovery, indent=2)+'\n')
    core(payload, artifact_root, base_map, source, output/'map', windows=WINDOWS)
    return discovery


def runtime(payload, artifact_root, map_directory):
    """Reuse the established RTKit Memory and scheduler's exact DAIF provider."""
    from check import WorkerMemory
    from handler_adapter import load_abi
    # Loading only these already implemented class definitions avoids importing
    # another directory's module named check/adapter into this interpreter.
    tree = ast.parse((RESEARCH/'ane_scheduler/check.py').read_text())
    namespace = {}
    selected = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'ExplicitDAIF']
    exec(compile(ast.Module(body=selected, type_ignores=[]),
                 str(RESEARCH/'ane_scheduler/check.py'), 'exec'), namespace)
    arch = namespace['ExplicitDAIF'](0)
    arch.events, arch.format_sites = [], {}
    bus = WorkerMemory(payload.read_bytes())
    bus.storage_admissions = []
    receipt = json.loads((map_directory/'source-receipt.json').read_text())
    bus.code = {int(w[0], 16): bytes.fromhex(w[1])
                for f in receipt['functions'] for w in f['words']}
    write = bus.write
    def publish(address, data):
        if OBJECT <= address and address+len(data) <= OBJECT+0x8000:
            missing = [a for a in range(address, address+len(data)) if a not in bus.bytes]
            for a in missing:
                bus.bytes[a] = 0xcc
            if missing:
                bus.storage_admissions.append(dict(pc=hex(bus.pc), address=hex(address),
                    size=len(data), newly_admitted=len(missing)))
        return write(address, data)
    bus.write = publish
    bus.put(STACK, b'\xcc'*0x8000)
    # Empty queue state is an explicit pre-call method input. All NID and
    # descriptor destination bytes remain absent until target writes them.
    for qid in range(8):
        bus.put(OBJECT+0x2014+qid*4, bytes(4))
    bus.put(0x50ab18, bytes(8))  # optional IRQ-statistics object absent
    return bus, arch, load_abi(artifact_root)


def frame(abi, pc, *, stack=STACK+0x7f00):
    f = abi.Frame()
    f.x[:] = [0x100+n for n in range(31)]
    C.memset(C.addressof(f.q), 0xa5, C.sizeof(f.q))
    f.pc, f.sp, f.x[30] = pc, stack, RETURN
    return f


def execute(payload, artifact_root, output):
    from initializer_got_runtime import run_maps
    from initializer_registry_thread import frame_json
    from program_variant import original_check
    from target_task import pack_overlay
    bus, arch, abi = runtime(payload, artifact_root, output/'map')
    maps = [(output/'map', dict(bus.code))]
    qid, nids, stages, paused = 2, (0x2d, 0x2e), [], []
    input_records = []
    for number, nid in enumerate(nids):
        record = bytearray((n*17+number*31+3)&255 for n in range(0x488))
        def field(offset, value, width):
            record[offset:offset+width] = value.to_bytes(width, 'little')
        for offset in (0x238, 0x240, 0x260):
            field(offset, 0, 8)
        field(0x230, 0, 4)
        field(0x410, qid, 4)
        field(0x420, nid, 4)
        address = DESCRIPTORS+number*0x1000
        bus.put(address, record)
        input_records.append(dict(address=hex(address), data=record.hex(),
            ABI='already parsed native task descriptor, upstream 77704/76f14 NID and ANEH metadata construction are not executed'))
    initial_ram = dict(bus.bytes)
    for slot in range(2):
        base = OBJECT+qid*0x910+slot*0x488+0x2038
        assert all(base+n not in initial_ram for n in range(0x488))
    def read(address, width):
        return int.from_bytes(bytes(bus.bytes[address+n] for n in range(width)), 'little')
    def stage(label, f, boundary=None):
        initial, memory = frame_json(f), dict(bus.bytes)
        bus.accesses = []
        result = run_maps(bus, arch, f, abi, maps, boundary=boundary)
        after, accesses = frame_json(f), list(bus.accesses)
        oracle = original_check(bus, arch, initial, memory, after, dict(bus.bytes), accesses)
        stages.append(dict(label=label, initial_frame=initial, final_frame=after,
            result=result, accesses=accesses, oracle=oracle))
        return f
    slots = []
    for number, nid in enumerate(nids):
        reserve = frame(abi, RESERVE, stack=STACK+0x1f00)
        reserve.x[0], reserve.x[1] = OBJECT, qid
        stage('target reserves available slot '+str(number), reserve, RETURN)
        slot = int(reserve.x[0])
        assert not reserve.error and slot == number
        slots.append(slot)
        base = OBJECT+qid*0x910+slot*0x488
        assert read(base+0x2458, 4) == 0xffffffff
        assert read(OBJECT+0x2014+qid*4, 4) == (1 if number == 0 else 3)
        producer = frame(abi, PUBLISH, stack=STACK+0x3f00+number*0x2000)
        producer.x[0], producer.x[1] = OBJECT, DESCRIPTORS+number*0x1000
        producer.x[2], producer.x[3] = slot, 0
        stage('full publication entry stops at actual timer read '+str(number), producer)
        assert producer.error == 1 and producer.pc == 0x43528
        assert producer.detail == 0x501378000
        strict_clock_frame = frame_json(producer)
        # Separate, explicit read-return ABI on this independent method Bus.
        # No MMIO byte is mapped and the actual strict clock Frame is retained.
        producer.pc, producer.error, producer.detail = 0x4352c, 0, 0
        timestamp = 0x12340000+number
        producer.x[0] = timestamp
        stage('explicit timestamp-return ABI -> native record copy '+str(number), producer, COPY_DONE)
        assert not producer.error and producer.pc == COPY_DONE and arch.daif == 0
        assert read(base+0x2458, 4) == nid
        assert read(base+0x2278, 8) == read(base+0x2298, 8) == 0
        assert read(base+0x2450, 8) == timestamp
        source = DESCRIPTORS+number*0x1000
        expected = bytearray(bus.bytes[source+n] for n in range(0x488))
        expected[0x418:0x420] = timestamp.to_bytes(8, 'little')
        assert bytes(bus.bytes[base+0x2038+n] for n in range(0x488)) == expected
        paused.append(dict(strict_clock_frame=strict_clock_frame,
            producer_frame=frame_json(producer), timestamp_return_ABI=hex(timestamp),
            qid=qid, slot=slot, NID=hex(nid), native_command_submitted=False))
    exhausted = frame(abi, RESERVE, stack=STACK+0x1f00)
    exhausted.x[0], exhausted.x[1] = OBJECT, qid
    stage('full native queue returns no available slot', exhausted, RETURN)
    assert not exhausted.error and exhausted.x[0] == 0xffffffff
    assert read(OBJECT+0x2014+qid*4, 4) == 3
    # The native event method receives a newly supplied event, and consumes
    # exclusively the slot state produced above on this exact same Bus.
    event = frame(abi, HEADER, stack=STACK+0x7f00)
    event.x[12] = nids[1]
    stage('native H16 event header for second published descriptor NID', event, 0x787fc)
    word = int(event.x[14])
    scalar = 0x3456789abcdef012
    event.pc, event.x[0], event.x[1], event.x[2] = EVENT, OBJECT, word, scalar
    stage('event NID -> target lookup -> published slot state', event, RETURN)
    assert not event.error and event.x[0] == qid
    output_address = OBJECT+qid*0x910+slots[1]*0x488+0x2290
    assert read(output_address, 8) == scalar
    effects = [r for s in stages for r in s['accesses'] if r[0] == 'w']
    assert any(r[:4] == ('w', 0x76c74, OBJECT+0x2014+qid*4, 4) for r in effects)
    assert any(r[:4] == ('w', 0x715f4, output_address, 8) for r in effects)
    report = dict(status='PASS', qid=qid, reserved_slots=slots, active_flags=3,
        descriptor_NIDs=[hex(n) for n in nids], event_header=hex(word),
        event_resolved_qid=int(event.x[0]), event_state_address=hex(output_address),
        event_state_value=hex(scalar), queue_exhausted_return=hex(exhausted.x[0]),
        new_original_instructions=sum(s['oracle']['instructions'] for s in stages),
        independent_method_Bus=True, NID_table_inputs=0,
        full_native_submit_completed=False, paused_producers=paused,
        strict_MMIO_read=dict(pc='0x43528', address='0x501378000', width=8),
        boundary='two explicit timestamp-return ABI inputs; metadata already parsed; publication paused at76d70 before later callbacks/hardware submit',
        native_AP_DMA_config_allocator_Bus_loaded=False, old_246_cases_executed=0)
    # Preserve each suspended producer's own live stack, independently of the
    # later reservation and event method calls on this same Bus.
    for row in paused:
        f = row['producer_frame']
        sp, fp = int(f['sp'], 16), int(f['x'][29], 16)
        row['live_stack'] = dict(address=hex(sp), data=bytes(bus.bytes[a]
            for a in range(sp, fp+16)).hex())
    (output/'trace.json').write_text(json.dumps(stages, indent=2)+'\n')
    (output/'checkpoint.json').write_text(json.dumps(dict(schema=1,
        input_records=input_records, initial_ram=pack_overlay({}, initial_ram),
        ram_overlay=pack_overlay(initial_ram, bus.bytes), event_frame=frame_json(event),
        paused_producers=paused, independent_native_method_ABI=True), indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k != 'paused_producers'}))
    return report


def check_saved_provenance(output):
    """Independently inspect saved original write beats, without rerunning CPU."""
    checkpoint = json.loads((output/'checkpoint.json').read_text())
    stages = json.loads((output/'trace.json').read_text())
    report = json.loads((output/'checks.json').read_text())
    initial = {int(r['address'], 16)+n: value for r in checkpoint['initial_ram']
               for n, value in enumerate(bytes.fromhex(r['data']))}
    writes = [r for stage in stages for r in stage['accesses'] if r[0] == 'w']
    replay, suspended_stacks = dict(initial), []
    for stage in stages:
        for row in stage['accesses']:
            if row[0] == 'w':
                replay.update((row[2]+n, value)
                    for n, value in enumerate(bytes.fromhex(row[4])))
        if stage['label'].startswith('explicit timestamp-return ABI'):
            f = stage['final_frame']
            a, z = int(f['sp'], 16), int(f['x'][29], 16)+16
            suspended_stacks.append({address: replay[address] for address in range(a, z)})
    saved_final = dict(initial)
    for row in checkpoint['ram_overlay']:
        saved_final.update((int(row['address'], 16)+n, value)
            for n, value in enumerate(bytes.fromhex(row['data'])))
    assert replay == saved_final, 'all final RAM must follow from original target write beats'
    assert len(suspended_stacks) == 2
    assert set(suspended_stacks[0]).isdisjoint(suspended_stacks[1])
    assert all(all(replay[a] == value for a, value in stack.items()) for stack in suspended_stacks)
    qid = report['qid']
    active = OBJECT+0x2014+qid*4
    transitions = [int.from_bytes(bytes.fromhex(r[4]), 'little')
                   for r in writes if r[2] == active]
    assert transitions == [1, 3]
    fields = []
    for slot, nid in enumerate(report['descriptor_NIDs']):
        base = OBJECT+qid*0x910+slot*0x488
        assert all(base+0x2038+n not in initial for n in range(0x488))
        for offset, width, name in ((0x2458, 4, 'NID'), (0x2278, 8, 'observer'),
                                    (0x2298, 8, 'token')):
            address = base+offset
            beat = next(r for r in reversed(writes)
                        if r[2] <= address and address+width <= r[2]+r[3])
            assert 0x936d0 <= beat[1] < 0x93974
            value = bytes.fromhex(beat[4])[address-beat[2]:address-beat[2]+width]
            expected = int(nid, 16) if name == 'NID' else 0
            assert int.from_bytes(value, 'little') == expected
            fields.append(dict(slot=slot, field=name, destination=hex(address),
                actual_target_writer=hex(beat[1]), value=hex(expected)))
    result = dict(status='PASS', target_execution_repeated=0,
        active_transitions=transitions, selected_slot_destination_input_bytes=0,
        field_publications=fields, independent_producer_stack_count=2,
        complete_final_RAM_reconstructed_from_original_target_writes=True,
        both_paused_producer_stacks_preserved=True)
    (output/'publication-provenance.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result))
    return result
