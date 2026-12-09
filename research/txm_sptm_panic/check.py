"""New staged FE handoff: original words versus compiled target, same memory."""
import argparse
import json
from pathlib import Path
import resource

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import unicorn
from unicorn import arm64_const as A

from panic_target import B, TB, image_read, images
from projection import RegisterProjection
from receiver_adapter import load_abi

CPU, STACK, RECORD, PANIC_STACK = 0x180000, 0x244000, 0x260000, 0x284000
ENV = ('s3_6_c15_c1_5', 'mdscr_el1', 's3_1_c15_c1_5', 's3_4_c15_c0_4', 'sctlr_el1')


class Bus:
    def __init__(self, sources, code, memory):
        self.sources, self.code, self.memory = sources, code, dict(memory)
        self.accesses = []
        self.pc = 0
        self.failed_beat = (0,)

    def put(self, address, data):
        self.memory.update((address + k, v) for k, v in enumerate(data))

    def peek(self, address, width):
        return bytes(self.memory[a] if a in self.memory else image_read(self.sources, a, 1)[0]
                     for a in range(address, address + width))

    def read(self, address, width):
        value = bytearray()
        for k in range(0, width, 8):
            a, n = address + k, min(8, width - k)
            self.failed_beat = (a,)
            data = self.peek(a, n)
            self.accesses.append(['r', self.pc, a, data.hex()])
            value.extend(data)
        return bytes(value)

    def write(self, address, data):
        for k in range(0, len(data), 8):
            a, part = address + k, data[k:k + 8]
            self.failed_beat = (a,)
            if not all(a + j in self.memory for j in range(len(part))):
                raise KeyError(('undeclared writable byte', a))
            self.put(a, part)
            self.accesses.append(['w', self.pc, a, bytes(part).hex()])

    def emit(self, event):
        return True

    def atomic_begin(self):
        raise AssertionError('no atomic before the chosen boundary')

    def atomic_end(self):
        pass


def architectural(frame):
    return (list(frame.x), frame.sp, frame.pc, frame.nzcv, bytes(frame.q))


class Original:
    """Unmodified normal words; only explicit system-register slots are hooked."""
    def __init__(self, bus, arch, frame, boundary, *, cpu_model=None):
        self.bus, self.arch, self.frame, self.boundary = bus, arch, frame, boundary
        self.u = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        if cpu_model is not None:
            self.u.ctl_set_cpu_model(cpu_model)
        self.u.ctl_set_tcg_buffer_size(16 * 1024**2)
        pages = {a & ~0xfff for a in (*bus.memory, *bus.code)}
        pages.add(boundary & ~0xfff)
        for page in sorted(pages):
            self.u.mem_map(page, 0x1000)
        for pc, word in bus.code.items():
            self.u.mem_write(pc, word)
        self.cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.before = None
        self.failure = None
        self.rollback = False
        self.u.hook_add(unicorn.UC_HOOK_CODE, self.instruction)
        self.u.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, self.memory)

    def reg(self, name):
        return getattr(A, 'UC_ARM64_REG_' + name.upper())

    def capture(self):
        return ([self.u.reg_read(self.reg('x' + str(k))) for k in range(31)],
                self.u.reg_read(A.UC_ARM64_REG_SP), self.u.reg_read(A.UC_ARM64_REG_PC),
                self.u.reg_read(A.UC_ARM64_REG_NZCV) >> 28,
                [self.u.reg_read(self.reg('q' + str(k))) for k in range(32)])

    def restore(self, values):
        x, sp, pc, nzcv, q = values
        for k, v in enumerate(x): self.u.reg_write(self.reg('x' + str(k)), v)
        for k, v in enumerate(q): self.u.reg_write(self.reg('q' + str(k)), v)
        for reg, v in ((A.UC_ARM64_REG_SP, sp), (A.UC_ARM64_REG_PC, pc),
                       (A.UC_ARM64_REG_NZCV, nzcv << 28)):
            self.u.reg_write(reg, v)

    def instruction(self, u, pc, size, context):
        if pc == self.boundary:
            u.emu_stop()
            return
        if pc not in self.bus.code:
            self.failure = ['unimplemented PC', pc]
            u.emu_stop()
            return
        self.bus.pc = pc
        self.before = self.capture()
        word = self.bus.code[pc]
        i = next(self.cs.disasm(word, pc))
        parts = i.op_str.split(', ')
        try:
            if i.mnemonic == 'mrs':
                value = self.arch.operation(pc, int.from_bytes(word, 'little'), 0, 0)
                u.reg_write(self.reg(parts[0]), value)
                u.reg_write(A.UC_ARM64_REG_PC, pc + 4)
            elif i.mnemonic == 'msr':
                value = u.reg_read(A.UC_ARM64_REG_SP) if parts[0] == 'spsel' else (
                    u.reg_read(self.reg(parts[1])) if parts[1].startswith('x') else 0)
                result = self.arch.operation(pc, int.from_bytes(word, 'little'), value, 0)
                if parts[0] == 'spsel': u.reg_write(A.UC_ARM64_REG_SP, result)
                u.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        except KeyError as exc:
            self.failure = ['architecture', pc, str(exc)]
            self.rollback = True
            u.emu_stop()

    def memory(self, u, kind, address, width, value, context):
        try:
            if kind == unicorn.UC_MEM_READ:
                u.mem_write(address, self.bus.read(address, width))
            else:
                self.bus.write(address, (value & ((1 << (8 * width)) - 1)).to_bytes(width, 'little'))
        except KeyError as exc:
            self.failure = ['memory', self.bus.pc, str(exc)]
            self.rollback = True
            u.emu_stop()

    def run(self):
        f = self.frame
        self.restore((list(f.x), f.sp, f.pc, f.nzcv,
                      [int.from_bytes(bytes(q), 'little') for q in f.q]))
        self.u.emu_start(f.pc, 0, count=10000)
        if self.rollback: self.restore(self.before)
        x, f.sp, f.pc, f.nzcv, q = self.capture()
        f.x[:] = x
        for k, value in enumerate(q): f.q[k][:] = value.to_bytes(16, 'little')
        if self.failure is None and f.pc != self.boundary:
            raise AssertionError(('instruction budget or unknown stop', hex(f.pc)))


def blocks(memory):
    rows = []
    for address in sorted(memory):
        if not rows or address != rows[-1][0] + len(rows[-1][1]): rows.append([address, bytearray()])
        rows[-1][1].append(memory[address])
    return [dict(address=hex(a), bytes=bytes(d).hex()) for a, d in rows]


def run(args):
    sources = images(args.artifact_root)
    abi = load_abi(args.artifact_root)
    receipt = json.loads((args.map / 'source-receipt.json').read_text())
    code = {int(w[0], 16): bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    saved = json.loads(args.txm_checkpoint.read_text())
    txm = abi.Frame.from_buffer_copy(bytes.fromhex(saved['frame']))
    assert txm.pc == TB + 0x5805c and txm.x[16] == 0xfe00000000
    memory = {int(row['address'], 16) + k: byte for row in saved['blocks']
              for k, byte in enumerate(bytes.fromhex(row['bytes']))}
    original_env = dict(zip(ENV, (0x1122334455667788, 0x23450001, 0x34560002,
                                   0x45670013, 0x56780004)))
    registers = dict(original_env, s3_6_c15_c11_1=CPU,
                     s3_6_c15_c10_3=0x7777, s3_6_c15_c10_6=0x8888,
                     s3_6_c15_c10_5=0x56000000)
    bus = Bus(sources, code, memory)
    for address, size in ((CPU, 0x1000), (STACK - 0x4000, 0x4000),
                          (RECORD, 0x80), (PANIC_STACK - 0x4000, 0x4000)):
        bus.put(address, bytes([0xa5]) * size)
    for address, value in ((CPU + 0x428, STACK), (B + 0x586e8, TB + 0x58000),
                           (B + 0x65028, RECORD), (B + 0xa4eb8, PANIC_STACK)):
        bus.put(address, value.to_bytes(8, 'little'))
    frame = abi.Frame.from_buffer_copy(bytes(txm))
    frame.pc, frame.sp, frame.x[0], frame.x[1] = B + 0x60ab8, STACK, 0x182000, 0
    arch = RegisterProjection(code, registers, {0: txm.sp, 1: STACK}, spsel=1)
    oracle_bus = Bus(sources, code, bus.memory)
    oracle_arch = arch.fork()
    oracle_frame = abi.Frame.from_buffer_copy(bytes(frame))
    # New producer-to-consumer experiment. Existing R23 cases are not invoked.
    abi.Native(bus, arch, frame, args.map / 'map.so').run(B + 0x60b60)
    Original(oracle_bus, oracle_arch, oracle_frame, B + 0x60b60).run()
    assert architectural(frame) == architectural(oracle_frame)
    assert bus.memory == oracle_bus.memory and bus.accesses == oracle_bus.accesses
    assert arch.registers == oracle_arch.registers and arch.events == oracle_arch.events
    assert arch.registers['s3_6_c15_c10_3'] == 0x13c0
    for k, name in enumerate(ENV):
        assert bus.peek(CPU + 0x960 + k * 8, 8) == original_env[name].to_bytes(8, 'little')
    produced_memory, produced_arch = dict(bus.memory), arch.fork()
    producer = dict(frame=bytes(frame).hex(), events=arch.events, accesses=bus.accesses,
                    original_env=original_env, saved_fields_base=hex(CPU + 0x960))
    reports = {}
    for name, expected in (('fe-panic-publication', B + 0x87a74),
                           ('missing-syndrome', B + 0x61920),
                           ('partial-environment-restore', B + 0x619e0),
                           ('missing-stack-bank', B + 0x619f8)):
        active = Bus(sources, code, produced_memory)
        selected = produced_arch.fork()
        selected.events = []
        # Explicit staged entry, not execution of ERET or SVC/GXF delivery.
        entry = abi.Frame.from_buffer_copy(bytes(txm))
        entry.pc, entry.sp = B + 0x64400, STACK
        selected.banks = {0: txm.sp, 1: STACK}
        selected.spsel = 1
        if name == 'missing-syndrome': del selected.registers['s3_6_c15_c10_5']
        if name == 'partial-environment-restore': del active.memory[CPU + 0x970]
        if name == 'missing-stack-bank': del selected.banks[0]
        other_bus, other_arch = Bus(sources, code, active.memory), selected.fork()
        other_frame = abi.Frame.from_buffer_copy(bytes(entry))
        stop = abi.Native(active, selected, entry, args.map / 'map.so').run(B + 0x87a74)
        original = Original(other_bus, other_arch, other_frame, B + 0x87a74)
        original.run()
        report = dict(pc=hex(entry.pc), frame=bytes(entry).hex(), native_stop=stop,
                      oracle_stop=original.failure, events=selected.events,
                      accesses=active.accesses, register_slots=selected.registers,
                      stack_banks=selected.banks, spsel=selected.spsel,
                      blocks=blocks(active.memory))
        reports[name] = report
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / 'checks.json').write_text(json.dumps(dict(producer=producer, cases=reports), indent=2))
        assert entry.pc == expected, (name, hex(entry.pc), stop)
        assert architectural(entry) == architectural(other_frame), name
        assert active.memory == other_bus.memory and active.accesses == other_bus.accesses, name
        assert selected.registers == other_arch.registers and selected.events == other_arch.events, name
        assert selected.banks == other_arch.banks and selected.spsel == other_arch.spsel, name
        assert active.peek(txm.x[0], 256).split(b'\0')[0].decode() == saved['message']
        if name == 'fe-panic-publication':
            assert all(selected.registers[n] == original_env[n] for n in ENV)
            assert selected.spsel == 0 and entry.x[0] == txm.x[0]
            assert entry.x[1] == 0 and entry.x[2] == 1 and entry.x[30] == B + 0x60fec
            for off, value in ((0x10, 1), (0x38, txm.x[0]), (0x40, 1)):
                assert active.peek(RECORD + off, 8) == value.to_bytes(8, 'little')
            (args.output / 'checkpoint.json').write_text(json.dumps(report, indent=2))
        elif name == 'partial-environment-restore':
            assert all(selected.registers[n] == original_env[n] for n in ENV[:2])
            assert selected.registers[ENV[2]] == 1 and selected.spsel == 1
        elif name == 'missing-stack-bank':
            assert all(selected.registers[n] == original_env[n] for n in ENV)
            assert selected.spsel == 1
        report['status'] = 'PASS'
    (args.output / 'checks.json').write_text(json.dumps(dict(status='PASS', new_cases=4,
        producer=producer, cases=reports,
        scope='explicit staged receiver entry; system-register storage projection; no ERET, SVC delivery, MMU/SPRR or guarded world emulation'), indent=2))
    print(json.dumps(dict(status='PASS', new_cases=4, next_pc=hex(B + 0x87a74),
                          words=len(code), producer_fields=5)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--txm-checkpoint', required=True, type=Path)
    p.add_argument('--map', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    args = p.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024**2,) * 2)
    run(args)
