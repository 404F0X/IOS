"""New finite IOVM-to-original-community request connection; no old cases rerun."""
import argparse
import json
from pathlib import Path
import struct

from community_ane import (PIN, CommunityANE, NeedInput, PendingRequest,
                           TargetSegment, build)


def format_segment(discovery, *, address, length, bits, label):
    """Execute a complete saved target OutputHost leaf on a NEW finite segment."""
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn import arm64_const as A
    entry = 0xfffffe0008656dc0 if bits == 64 else 0xfffffe0008653970
    function = next(f for f in discovery['functions'] if int(f['entry'], 16) == entry)
    words = function['words']
    code = b''.join(bytes.fromhex(w[1]) for w in words)
    if len(words) != 7 or [int(w[0], 16) for w in words] != list(range(entry, entry + 28, 4)):
        raise ValueError('expected complete seven-word target OutputHost function')
    storage, stack, sentinel, index = 0x71000000, 0x72000000, 0x73000000, 1
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    for page in (entry & ~0xfff, storage, stack, sentinel):
        uc.mem_map(page, 0x1000)
    uc.mem_write(entry, code)
    uc.mem_write(storage, b'\xcc' * 0x100)
    registers = list(range(A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X0 + 29)) + [A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30]
    values = [0xa000 + n for n in range(31)]
    values[1:5] = [address, length, storage, index]
    values[30] = sentinel
    for register, value in zip(registers, values):
        uc.reg_write(register, value)
    uc.reg_write(A.UC_ARM64_REG_SP, stack + 0xf00)
    uc.reg_write(A.UC_ARM64_REG_NZCV, 0xa0000000)
    def snapshot():
        return dict(x=[hex(uc.reg_read(r)) for r in registers],
                    sp=hex(uc.reg_read(A.UC_ARM64_REG_SP)),
                    pc=hex(uc.reg_read(A.UC_ARM64_REG_PC)),
                    nzcv=hex(uc.reg_read(A.UC_ARM64_REG_NZCV)))
    uc.reg_write(A.UC_ARM64_REG_PC, entry)
    initial, pcs, writes = snapshot(), [], []
    uc.hook_add(UC_HOOK_CODE, lambda u, pc, size, ctx: pcs.append(hex(pc)))
    uc.hook_add(UC_HOOK_MEM_WRITE, lambda u, kind, a, n, v, ctx:
                writes.append(dict(pc=hex(u.reg_read(A.UC_ARM64_REG_PC)), address=hex(a),
                                   size=n, bytes=(v & ((1 << (n * 8)) - 1)).to_bytes(n, 'little').hex())))
    uc.emu_start(entry, sentinel, count=20)
    if uc.reg_read(A.UC_ARM64_REG_PC) != sentinel or len(pcs) != 7:
        raise AssertionError('target formatter did not return through its complete leaf')
    width = bits // 4
    descriptor = bytes(uc.mem_read(storage + index * width, width))
    mask = (1 << bits) - 1
    expected = struct.pack('<QQ' if bits == 64 else '<II', address & mask, length & mask)
    if descriptor != expected or uc.reg_read(registers[0]) != 1:
        raise AssertionError('target segment ABI differs')
    memory = bytes(uc.mem_read(storage, 0x100))
    if memory != b'\xcc' * width + expected + b'\xcc' * (0x100 - width * 2):
        raise AssertionError('formatter changed bytes outside the segment')
    return descriptor, dict(label=label, entry=hex(entry), source_words=words,
        inputs=dict(address=hex(address), length=hex(length), index=index,
                    origin='new explicit finite DMA-service segment ABI; no native program mapping'),
        initial_frame=initial, final_frame=snapshot(), instructions=pcs, writes=writes,
        segment_bytes=descriptor.hex(), native_program_IOVA=False)


def check(source_root, target_discovery, target_config, output):
    output.mkdir(parents=True, exist_ok=True)
    experiment = dict(
        hypothesis='Target OutputHost64 IOVM records can supply unchanged eiln/ane request construction when their complete ranges fit its u32 IOVA ABI.',
        expected='Original ane_submit computes command/kernel BAR split and BTSP IOVA, then returns -EINPROGRESS at an explicit software task-manager handoff; wider IOVAs stop before truncation.',
        exclusion='Different copied IOVA/BAR fields, lost descriptor bytes, or native task-manager execution rejects this connection.',
        inputs='New finite segment and task-field ABIs only; saved discovery/config consumed without rerunning old checks.',
    )
    (output / 'experiment.json').write_text(json.dumps(experiment, indent=2) + '\n')
    discovery = json.loads(target_discovery.read_text())
    target = json.loads(target_config.read_text())
    if target['DT']['compatible'] != 'ane,t8132exclave' or target['DT']['ane_type'] != 0x100:
        raise ValueError('expected retained target T8132 evidence')
    context = dict(config_receipt=str(target_config.resolve()),
                   native_ane_type=target['DT']['ane_type'], native_variant=0xc0,
                   native_notify=target['notification_address'],
                   binding='only IOVM field representation; target native objects and program backing absent')
    library = build(source_root, output / 'build')
    community = CommunityANE(library)
    traces, segments = [], []
    # These are new finite ABI inputs. The addresses are not copied into the
    # retained AP/firmware Bus and are not claimed as actual program mappings.
    for handle, tile, address, length in (
        (11, 0, 0x24004000, 0x10000),
        (12, None, 0x24018000, 0x4000),
        (13, 4, 0x24020000, 0x8000),
    ):
        label = 'new finite ' + ('BTSP' if tile is None else 'tile ' + str(tile))
        raw, trace = format_segment(discovery, address=address, length=length, bits=64, label=label)
        traces.append(trace)
        segments.append(TargetSegment(handle, tile, raw, 64,
            'target-segments.json:' + label + '; new explicit DMA-service ABI, not native program mapping'))
    fields = dict(tsk_size=0x1235, td_size=0x80, td_count=3, page_shift=14,
                  task_origin='new explicit Linux submit/task ABI; ANEH program not supplied', target_context=context)
    pending = community.prepare(segments, **fields)
    req = pending.state['request']
    expected_bar = [0] * 32
    expected_bar[0], expected_bar[1], expected_bar[4] = 0x24004000, 0x24005240, 0x24020000
    assert req == dict(qid=4, nid=0x40, td_size=0x80, td_count=3,
                       btsp_iova=0x24018000, bar=expected_bar)
    checkpoint = output / 'checkpoint.json'
    checkpoint.write_text(json.dumps(pending.snapshot(), indent=2) + '\n')
    restored = PendingRequest.restore(json.loads(checkpoint.read_text()))
    assert restored.snapshot() == pending.snapshot()
    # A new 64-bit target formatter input exposes the source ABI incompatibility.
    high, trace = format_segment(discovery, address=0x100004000, length=0x10000,
                                bits=64, label='new finite IOVA above u32')
    traces.append(trace)
    try:
        community.prepare([TargetSegment(11, 0, high, 64, 'target-segments.json:new finite IOVA above u32')]
                          + segments[1:], **fields)
    except NeedInput as error:
        assert error.detail['kind'] == 'community_32bit_IOVA_window'
        width_stop = error.detail
    else:
        raise AssertionError('64-bit target IOVA was silently narrowed')
    try:
        community.prepare(segments, **dict(fields, tsk_size=0))
    except NeedInput as error:
        assert error.detail == dict(kind='original_ane_submit_rejected', returncode=-22, enqueue_calls=0)
        original_validation = error.detail
    else:
        raise AssertionError('original zero-task validation did not execute')
    (output / 'target-segments.json').write_text(json.dumps(dict(
        target_discovery=str(target_discovery.resolve()), new_cases=traces), indent=2) + '\n')
    report = dict(status='PASS', source_project='eiln/ane', source_pin=PIN,
        source_function='ane/src/ane_drv.c:227-285 ane_submit (unchanged)',
        original_C_function_invocations=2, new_target_formatter_invocations=4,
        new_target_instructions=sum(len(t['instructions']) for t in traces),
        connected_request=req, checkpoint_restored_exactly=True,
        target_64bit_IOVA_stop=width_stop, original_input_validation=original_validation,
        shared_contract='existing IOVM address/length -> software Linux buffer handle -> original BAR/BTSP request construction',
        original_software_boundary_return=-115, actual_device_enqueues=0,
        original_task_manager_executions=0, native_program_IOVA_produced=False,
        native_transport_resumed=False, hardware_operations=0, old_checks_reexecuted=False,
        remaining=['native task-manager compatibility/binding', 'native DMA and program backing',
                   'AP205 transport and firmware program consumption'])
    (output / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source-root', 'target-discovery', 'target-config', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    check(**vars(parser.parse_args()))
