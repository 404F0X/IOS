"""New complete postMailbox compositions, with strict late-stop variants."""
import argparse
import ctypes as C
import json
from pathlib import Path

from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID
from unicorn import arm64_const as A
import send as s
import interrupt_lock as irq
import pipeline as p
from pipeline_target import B, POST, DEFAULT_KERNEL, build
from community_codec import PIN
from community_session import OriginalProtocol

OBJECT, PACKET, REGISTERS, LOCK, THREAD = 0x410000, 0x420000, 0x500000, 0x440000, 0x610000
STACK, STACK_SIZE, SP, RETURN = 0x720000, 0x8000, 0x727f00, 0x7fff8700
MESSAGE = 0xdeadbeef3456a507


def put(state, address, width, value):
    state.memory.update((address + n, byte) for n, byte in enumerate(value.to_bytes(width, 'little')))


def fixture(case, protocol, q, source, abi):
    state = p.State(protocol, mapped_base=REGISTERS, q=q, source=source,
        architecture=dict(daif=0x200, tpidr_el1=THREAD),
        registers={} if case == 'late-register-input' else {0x8110: 0x20000})
    state.memory.update((STACK + n, 0xcc) for n in range(STACK_SIZE))
    def sign(pointer, modifier, key):
        return s.qarma.sign_canonical48(pointer, modifier, *p.LAB_KEYS[key], algorithm='qarma5', version='base')
    put(state, OBJECT, 8, sign(source['vtable'], s.blend(OBJECT, 0xcda1), 'DA'))
    for row in source['slots']:
        assert row['auth'] == 1 and row['key'] == 0 and row['addrdiv'] == 1
        put(state, row['address'], 8, sign(row['target'],
            s.blend(row['address'], row['diversity']), 'IA'))
    for offset, width, value in ((0x121, 1, 0), (0x108, 1, 1), (0x158, 4, 0),
            (0x133, 1, 0), (0x148, 4, 2), (0xd0, 8, LOCK), (0xd8, 4, 0xcccccccc),
            (0x100, 8, REGISTERS), (0x90, 8, 0x630000 if case == 'live-trace-input' else 0),
            (0x98, 4, 16), (0xa0, 4, 0), (0xa4, 4, 2)):
        put(state, OBJECT + offset, width, value)
    put(state, PACKET, 8, MESSAGE)
    put(state, PACKET + 8, 8, 0)
    put(state, LOCK, 8, 0)
    put(state, THREAD + 0x1a8, 4, 1)
    frame = abi.Frame()
    frame.x[:] = [0xabcd000000000000 + n for n in range(31)]
    frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[4] = OBJECT, 0, PACKET, 0, 0
    frame.x[30], frame.sp, frame.pc, frame.nzcv = RETURN, SP, POST, 9
    C.memset(C.addressof(frame.q), 0xbc, C.sizeof(frame.q))
    return state, frame


def ordered(state, persistent=False):
    result = []
    for row in state.trace:
        if row['op'] in ('load', 'store'):
            for n, byte in enumerate(row['value'].to_bytes(row['width'], 'little')):
                a = row['address'] + n
                if not persistent or not STACK <= a < STACK + STACK_SIZE:
                    result.append((row['op'], row['pc'], a, byte))
        elif row['op'] == 'compare_exchange_acquire':
            result.append(row)
    return result


def required(frame, bus, architecture):
    if frame.pc == RETURN and not frame.error:
        return None
    if frame.error == 1:
        return bus.required
    if frame.error == 3:
        return architecture.required
    if frame.error == 2:
        assert frame.pc == B + 0x857cf9c
        return dict(kind='service', pc=frame.x[30] - 4, target=frame.pc,
                    args=list(frame.x[:3]), role='unimplemented real transport callee')
    raise AssertionError(s.snapshot(frame))


def original(initial, code, sites, expected, final_state, *, return_context=False):
    state, frame = initial
    bus = irq.Bus(state)
    architecture = p.Architecture(state, dict(sites), p.LAB_KEYS)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    stop = expected.pc
    pages = ({stop & ~0xfff} | {a & ~0xfff for a in code}
             | {a & ~0xfff for a in state.memory}
             | {a & ~0xfff for a in state.peer.addresses})
    if 'debug_GOT' in state.source:
        pages.add(s.DEBUG_GOT & ~0xfff)
    for page in pages:
        uc.mem_map(page, 0x1000)
    for pc, data in code.items():
        uc.mem_write(pc, data)
    regs = list(range(A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X0 + 29)) + [A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30]
    count = 0
    faults = []
    def instruction(u, pc, width, user):
        nonlocal count
        if pc == stop:
            u.emu_stop()
            return
        count += 1
        bus.pc = pc
        if pc not in sites:
            return
        word, op = sites[pc]
        if op == 'casa':
            address, old, desired = (u.reg_read(regs[n]) for n in (0, 8, 1))
            bus.atomic_begin()
            observed = int.from_bytes(bus.read(address, 8), 'little')
            if old == observed:
                bus.write(address, desired.to_bytes(8, 'little'))
            bus.emit(['event', pc, 4, 8, address, old, desired, observed])
            u.reg_write(regs[8], observed)
            u.reg_write(A.UC_ARM64_REG_PC, pc + 4)
            return
        if op in ('pacibsp', 'autibsp', 'retab'):
            pointer, modifier = u.reg_read(regs[30]), u.reg_read(A.UC_ARM64_REG_SP)
        elif op in ('autda', 'pacda'):
            pointer, modifier = u.reg_read(regs[word & 31]), u.reg_read(regs[(word >> 5) & 31])
        elif op == 'xpacd':
            pointer, modifier = u.reg_read(regs[word & 31]), 0
        elif op in ('blraa', 'braa'):
            pointer, modifier = u.reg_read(regs[(word >> 5) & 31]), u.reg_read(regs[word & 31])
        else:
            pointer = modifier = 0
        value = architecture.operation(pc, word, pointer, modifier)
        if op in ('pacibsp', 'autibsp'):
            u.reg_write(regs[30], value)
        elif op in ('autda', 'pacda', 'xpacd'):
            u.reg_write(regs[word & 31], value)
        elif op in ('retab', 'blraa', 'braa'):
            if op == 'blraa':
                u.reg_write(regs[30], pc + 4)
            u.reg_write(A.UC_ARM64_REG_PC, value)
            return
        elif op == 'mrs':
            u.reg_write(regs[word & 31], value)
        u.reg_write(A.UC_ARM64_REG_PC, pc + 4)
    def read(u, kind, a, n, value, user):
        bus.pc = u.reg_read(A.UC_ARM64_REG_PC)
        u.mem_write(a, bus.read(a, n))
    def write(u, kind, a, n, value, user):
        bus.pc = u.reg_read(A.UC_ARM64_REG_PC)
        bus.write(a, (value & ((1 << (n * 8)) - 1)).to_bytes(n, 'little'))
    uc.hook_add(UC_HOOK_CODE, instruction)
    uc.hook_add(UC_HOOK_MEM_READ, read)
    uc.hook_add(UC_HOOK_MEM_WRITE, write)
    def invalid(u, kind, address, width, value, user):
        faults.append(dict(pc=hex(u.reg_read(A.UC_ARM64_REG_PC)),
            address=hex(address), width=width, kind=kind,
            x=[hex(u.reg_read(reg)) for reg in regs[:4]]))
        return False
    uc.hook_add(UC_HOOK_MEM_INVALID, invalid)
    for reg, value in zip(regs, frame.x):
        uc.reg_write(reg, value)
    uc.reg_write(A.UC_ARM64_REG_SP, frame.sp)
    uc.reg_write(A.UC_ARM64_REG_PSTATE, (frame.nzcv << 28) | 4)
    for n in range(32):
        uc.reg_write(A.UC_ARM64_REG_Q0 + n, int.from_bytes(bytes(frame.q[n]), 'little'))
    try:
        uc.emu_start(frame.pc, stop + 4, count=10000)
    except UcError as exc:
        raise AssertionError(dict(raw_faults=faults, expected=s.snapshot(expected))) from exc
    assert [uc.reg_read(r) for r in regs] == list(expected.x), 'full GPR'
    assert uc.reg_read(A.UC_ARM64_REG_PC) == expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP) == expected.sp
    assert (uc.reg_read(A.UC_ARM64_REG_PSTATE) >> 28) & 15 == expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0 + n).to_bytes(16, 'little') for n in range(32)) == bytes(expected.q)
    assert state.memory == final_state.memory, 'full same-Bus RAM'
    assert ordered(state) == ordered(final_state), 'all ordered bytes/atomics'
    assert state.architecture == final_state.architecture
    assert state.arch_events == final_state.arch_events
    assert state.peer.snapshot() == final_state.peer.snapshot()
    if return_context:
        frame.x[:] = [uc.reg_read(reg) for reg in regs]
        frame.sp, frame.pc = uc.reg_read(A.UC_ARM64_REG_SP), uc.reg_read(A.UC_ARM64_REG_PC)
        frame.nzcv = (uc.reg_read(A.UC_ARM64_REG_PSTATE) >> 28) & 15
        C.memmove(C.addressof(frame.q), bytes(expected.q), C.sizeof(frame.q))
        return count, state, frame
    return count


def check(artifacts, q, kernel=DEFAULT_KERNEL):
    assert not (q / 'sep-pipeline/checks.json').exists(), 'new pipeline already retained'
    out, source = build(kernel, artifacts, q)
    abi = s.load_abi(artifacts)
    protocol = OriginalProtocol(artifacts / ('sources/m1n1-' + PIN))
    code = {int(w[0], 16): bytes.fromhex(w[1]) for f in source['functions'] for w in f['words']}
    special = ('pacibsp', 'autibsp', 'retab', 'autda', 'xpacd', 'blraa', 'braa', 'mrs', 'msr', 'wfe', 'casa')
    sites = {int(w[0], 16): (int.from_bytes(bytes.fromhex(w[1]), 'little'), w[2])
             for f in source['functions'] for w in f['words'] if w[2] in special}
    rows = []
    for case in ('post-send-unlock-return', 'late-register-input', 'live-trace-input'):
        state, frame = fixture(case, protocol, q, source, abi)
        initial = s.snapshot(frame)
        bus = irq.Bus(state)
        architecture = p.Architecture(state, dict(sites), p.LAB_KEYS)
        engine = abi.Native(bus, architecture, frame, out / 'map/map.so')
        engine.run(RETURN)
        need = required(frame, bus, architecture)
        instructions = original(fixture(case, protocol, q, source, abi), code, sites, frame, state)
        reference, _ = fixture(case, protocol, q, source, abi)
        result = p.readable(reference, OBJECT, PACKET)
        assert result['required'] == need, (case, result, need)
        persistent = lambda x: {a: v for a, v in x.memory.items() if not STACK <= a < STACK + STACK_SIZE}
        assert persistent(reference) == persistent(state), 'C persistent RAM'
        assert ordered(reference, True) == ordered(state, True), 'C ordered persistent bytes'
        assert reference.architecture == state.architecture
        assert reference.arch_events == state.arch_events
        assert reference.peer.snapshot() == state.peer.snapshot()
        assert state.peer.inbox == [dict(word0=MESSAGE, word1=0)]
        assert int.from_bytes(bytes(state.memory[OBJECT + 0x148 + n] for n in range(4)), 'little') == 1
        lock_owner = int.from_bytes(bytes(state.memory[LOCK + n] for n in range(8)), 'little')
        if case == 'live-trace-input':
            assert lock_owner == THREAD and state.architecture['daif'] == 0x3c0
            assert need['target'] == B + 0x857cf9c
        else:
            assert lock_owner == 0 and state.architecture['daif'] == 0x200
        if case == 'post-send-unlock-return':
            assert need is None and frame.x[0] == result['x0'] == 0 and result['status'] == 1
        elif case == 'late-register-input':
            assert need['kind'] == 'MMIO_register_input'
        destination = out / case
        destination.mkdir(exist_ok=True)
        s.save(destination / 'checkpoint.json.gz', frame, state, dict(
            initial_frame=initial, required=need, source='../source.json',
            LAB='single explicit ready-object ABI; constructors, heap and mapping lifecycle remain required',
            software_LAB_keys={k: list(map(hex, v)) for k, v in p.LAB_KEYS.items()},
            architecture=state.architecture, arch_events=state.arch_events,
            peer=state.peer.snapshot(), register_inputs=state.register_inputs,
            native_provider_constructed=False))
        row = dict(name=case, original_instructions=instructions, pc=hex(frame.pc), required=need,
            full_Frame_RAM_architecture_order_equal=True, C_persistent_RAM_architecture_order_equal=True,
            inbox=state.peer.inbox, lock_owner=hex(lock_owner), daif=hex(state.architecture['daif']))
        (destination / 'result.json').write_text(json.dumps(row, indent=2) + '\n')
        rows.append(row)
    report = dict(status='PASS', paths=rows, new_words=source['new_words'],
        new_original_instructions=sum(row['original_instructions'] for row in rows),
        scope='whole postMailbox call on one explicit ready-object ABI, finite register input/software FIFO',
        native_provider_and_mapping_produced=False, old_cases_rerun=False, hardware_operations=0)
    (out / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', paths=len(rows), new_original_instructions=report['new_original_instructions'])))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--q', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, default=DEFAULT_KERNEL)
    check(**vars(parser.parse_args()))
