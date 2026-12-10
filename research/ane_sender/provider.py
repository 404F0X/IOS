"""Finite provider components on the retained ANE Bus and explicit LAB PAC.

The suffix ABI starts immediately after the base constructor returns X0.
Its eight-byte output is consumed by a separate caller-component ABI, never
by the paused full initializer or allocator.
"""
import ctypes as C
import gzip
import json
from pathlib import Path
from initializer_registry_vm import prepare as prepare_vm
from initializer_registry_thread import frame_json
from initializer_got_runtime import run_maps, worker
from initializer_got import RejectImagePAC
from ap_pauth import qarma

B = 0xFFFFFE0000000000
CALL, SUFFIX, SUFFIX_END = B+0x8EB3144, B+0x88B0938, B+0x88B0954
MISS, NEXT = B+0x8EB3580, B+0x8EB1308
DRIVER, OBJECT, STACK, STACK_SIZE = 0x290000, 0x6F010000, 0x6F020000, 0x10000
GOT, TYPE_REF, GETTER_FIELD = B+0x7C26DC8, B+0x7B3ED70, B+0x7B3EDC8
VTABLE, META, GETTER = B+0x7B3ED90, B+0xAC85C48, B+0x88B08AC


def prepare(kernel, payload, artifact_root, source_checkpoint, map_directory, branch):
    saved, bus, abi, arch, maps, image = prepare_vm(
        kernel, payload, artifact_root, source_checkpoint, [map_directory])
    # Bind the outer cache for exactly these two immutable format8 fields.
    raw, _, _, ap_image, fixups = __import__('initializer_got').loader(kernel, artifact_root)
    image = type(ap_image)(raw, 0, fixups, RejectImagePAC())
    for field, target, contract in ((TYPE_REF, META, (0, 0, 0, 0)),
                                    (GETTER_FIELD, GETTER, (1, 0, 1, 0xFFFC))):
        r = fixups[field]
        assert r['target'] == target
        assert tuple(r[k] for k in ('auth','key','addrdiv','diversity')) == contract
    bus.provider_relocations, bus.provider_admissions = [], []
    old_read, old_write = bus.read, bus.write

    def read(address, width):
        if address in (TYPE_REF, GETTER_FIELD) and width == 8:
            r = fixups[address]
            assert int.from_bytes(bytes(image.raw_byte(address+n) for n in range(8)), 'little') == r['raw']
            value, modifier = r['target'], None
            if r['auth']:
                modifier = address & ((1 << 48)-1) | r['diversity'] << 48
                config, key = arch._context(bus.pc, 'APIA')
                value = qarma.sign_canonical48(value, modifier, key['lo'], key['hi'],
                    algorithm=config['algorithm'], version=config['version'])
            data = value.to_bytes(8, 'little')
            bus.provider_relocations.append(dict(pc=hex(bus.pc), field=hex(address),
                target=hex(r['target']), modifier=None if modifier is None else hex(modifier),
                authenticated=bool(r['auth']), software_LAB=bool(r['auth'])))
            bus.accesses.append(('r', bus.pc, address, width, data.hex()))
            return data
        return old_read(address, width)

    def write(address, data):
        if address == DRIVER+0x1F0 and len(data) == 8 and bus.pc == B+0x8EB3158:
            if not any(address+n in bus.bytes for n in range(8)):
                bus.put(address, b'\xCC'*8)
                bus.provider_admissions.append(dict(pc=hex(bus.pc), address=hex(address),
                    size=8, initial='CC', purpose='actual caller store destination'))
        return old_write(address, data)

    bus.read, bus.write = read, write
    assert all(STACK+n not in bus.bytes for n in range(STACK_SIZE))
    assert all(DRIVER+0x1F0+n not in bus.bytes for n in range(8))
    assert all(OBJECT+n not in bus.bytes for n in range(8))
    bus.put(STACK, b'\xCC'*STACK_SIZE)
    if branch == 'vptr-suffix':
        bus.put(OBJECT, b'\xCC'*8)
    elif branch not in ('null', 'missing-object'):
        raise ValueError(branch)
    frame = abi.Frame()
    frame.x[:] = [0x100+n for n in range(31)]
    C.memset(C.addressof(frame.q), 0xA5, C.sizeof(frame.q))
    frame.sp, frame.x[30] = STACK+STACK_SIZE-0x100, 0x7FFF3000
    frame.pc = CALL
    frame.x[19], frame.x[20] = DRIVER, 0 if branch == 'null' else OBJECT
    return saved, bus, abi, arch, maps, frame


def execute(kernel, payload, artifact_root, source_checkpoint, map_directory, branch, output):
    saved, bus, abi, arch, maps, frame = prepare(
        kernel, payload, artifact_root, source_checkpoint, map_directory, branch)
    stages = []

    def stage(label, boundary):
        initial, begin = frame_json(frame), len(bus.accesses)
        result = run_maps(bus, arch, frame, abi, maps, boundary=boundary)
        stages.append(dict(label=label, initial_frame=initial, final_frame=frame_json(frame),
            access_begin=begin, access_end=len(bus.accesses), result=result))

    if branch == 'vptr-suffix':
        frame.pc, frame.x[0] = SUFFIX, OBJECT
        stage('explicit base-constructor-return vptr suffix', SUFFIX_END)
        assert frame.pc == SUFFIX_END and not frame.error
        frame.pc, frame.x[19], frame.x[20] = CALL, DRIVER, OBJECT
        frame.error = frame.detail = 0
    stage('explicit caller component ABI', MISS if branch == 'null' else NEXT)
    if branch == 'missing-object':
        assert frame.pc == B+0x857DA30 and frame.error == 1
        assert bus.failed_beat == (OBJECT, 8)
        assert all(DRIVER+0x1F0+n not in bus.bytes for n in range(8))
    else:
        assert not frame.error and frame.pc == (MISS if branch == 'null' else NEXT)
        value = int.from_bytes(bytes(bus.bytes[DRIVER+0x1F0+n] for n in range(8)), 'little')
        assert value == (0 if branch == 'null' else OBJECT)
    cp = worker.checkpoint(frame, arch.provider, bus)
    cp['architecture'] = dict(arch.report(), ap_thread=dict(
        registers={k:hex(v) for k,v in arch.provider.registers.items()},
        requests=arch.provider.requests, publications=arch.provider.publications))
    cp['initializer'] = dict(saved['initializer'], provider_component=dict(
        branch=branch, paused_vm_frame=saved['frame'],
        paused_allocator_frame=saved['initializer']['registry_vm']['paused_allocator_frame'],
        stages=stages, source_checkpoint=str(source_checkpoint),
        ABI='separate explicit components on own ANE Bus; object storage is only eight bytes',
        full_initializer_resumed=False, instanceConstructed_executed=False))
    output.mkdir(parents=True, exist_ok=True)
    with gzip.open(output/'checkpoint.json.gz','wt') as stream:
        json.dump(cp, stream, separators=(',',':'))
    with gzip.open(output/'effects.json.gz','wt') as stream:
        json.dump(dict(accesses=bus.accesses, relocations=bus.provider_relocations,
            admissions=bus.provider_admissions), stream, separators=(',',':'))
    return cp, bus
