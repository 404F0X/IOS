"""Run the kernel qsort and startup comparator on the selected boot thread.

The raw arm64 run and C map each own a stack, record array and software
PAuth context. A shadow of the C instruction stream tracks typed spills.
"""

from __future__ import annotations

import ctypes as C
import functools
import struct
import subprocess
from collections import Counter
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

from pmap_bootstrap_cpu_selection_check import B, cpu, load, memory, phys, pte, save
from research.xnu_bootstrap.adapter import load_abi

uc, ar = pte.uc, pte.ar
GPR = pte.data.raw_oracle.GPR
SORT, SORT_END = B + 0x84E57B0, B + 0x84E6E7C
CMP, CMP_END = B + 0x8730F10, B + 0x8730F4C
TABLE, LIMIT, RETURN = B + 0xAC6F258, B + 0xAC7F728, B + 0x8730C20
STACK_BYTES = 0x8000
MAX_STEPS = 500000
SPECIAL = {"blraa", "pacibsp", "retab"}


def bind(k, directory, co):
    return bind_functions(k, directory, co, {
        "qsort_complete": (SORT, SORT_END), "startup_entry_cmp": (CMP, CMP_END)
    })


def bind_functions(k, directory, co, spans):
    receipt = load(directory / "source-receipt.json")
    functions = [fn for fn in receipt["functions"] if fn["name"] in spans]
    words = {int(row[0], 16): bytes.fromhex(row[1]) for fn in functions for row in fn["words"]}
    assert words.keys() == {pc for start, end in spans.values() for pc in range(start, end, 4)}
    dis = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    dis.detail = True
    ops = {}
    for pc, raw in words.items():
        assert k.word(pc)[0] == raw, hex(pc)
        ops[pc] = next(dis.disasm(raw, pc))
    save(co / "source-receipt.json", dict(build="21G93", functions=functions))
    return words, ops


def build(directory, co):
    # Keep the shared map untouched. Observe the executed PCs before dispatch
    # so the C register-origin shadow runs entirely from the C side.
    source = (directory / "map.c").read_text()
    # Keep machine state outside the automatic storage of the setjmp
    # function. A strict stop can then report the exact partial frame.
    start, end = "Machine m={0},*s=&m;", "return rc?-1:0;"
    assert source.count(start) == source.count(end) == 1
    source = "#include <stdlib.h>\n" + source.replace(
        start, "Machine *s=calloc(1,sizeof(*s));if(!s)return -1;"
    ).replace(end, "free(s);" + end)
    marker = "switch(s->pc){"
    assert source.count(marker) == 1
    source = f"unsigned long long startup_pc[{MAX_STEPS}];\n" + source.replace(
        marker,
        f"if (step >= {MAX_STEPS}) stop(s,8,s->pc); startup_pc[step]=s->pc; " + marker,
    )
    so = co / "startup.so"
    subprocess.run(
        ["cc", "-shared", "-fPIC", "-O0", "-I", str(directory), "-x", "c", "-", "-o", str(so)],
        input=source, text=True, check=True,
    )
    return so.resolve()


class Architecture:
    def __init__(self, c, ops, callback=(CMP, 0xE4FE)):
        assert c["callback_signing"] == "software-APIA-zero-EnIA"
        self.c, self.ops = c, ops
        self.callback = callback
        self.machine = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        pte.configure(self.machine, c)
        self.core = self.machine._pac_cpu
        self.core.cpr_write(3, 0, 1, 0, 0, c["pauth"]["sctlr_el1"] | (1 << 31))
        self.core.cpr_write(3, 0, 2, 1, 0, 0)
        self.core.cpr_write(3, 0, 2, 1, 1, 0)
        self.events = []
        self.authenticate = functools.lru_cache(maxsize=32)(self.branch)

    def branch(self, word, pointer, modifier):
        core = self.core
        core.mem_write(0x200000, struct.pack("<I", word))
        core.ctl_remove_cache(0x200000, 0x200004)
        core.reg_write(GPR[(word >> 5) & 31], pointer)
        core.reg_write(GPR[word & 31], modifier)
        try:
            core.emu_start(0x200000, 0, count=1)
        except uc.UcError:
            if core.reg_read(ar.UC_ARM64_REG_PC) == 0x200000:
                raise
        assert core.reg_read(ar.UC_ARM64_REG_LR) == 0x200004
        return core.reg_read(ar.UC_ARM64_REG_PC)

    def operation(self, pc, word, pointer, modifier):
        op = self.ops[pc]
        assert bytes(op.bytes) == struct.pack("<I", word)
        if op.mnemonic == "blraa":
            value = self.authenticate(word, pointer, modifier)
            assert (value, modifier) == self.callback
        else:
            kind = {"pacibsp": 17, "retab": 18}[op.mnemonic]
            event = pte.pac(self.machine, self.c, kind, pc, pointer, modifier, {pc: bytes(op.bytes)})
            value = event["value"]
        self.events.append([pc, word, pointer, modifier, value])
        return value


class Bus:
    callback = CMP, 0xE4FE
    saved_pairs = (range(SORT + 8, SORT + 32, 4), range(SORT_END - 32, SORT_END - 8, 4))

    def __init__(self, c, arch):
        self.cells = memory(c["blocks"])
        self.sp = c["sp"]
        self.arch = arch
        self.accesses, self.steps = [], []
        self.low = self.sp
        self.written = set()
        self.emitted = 0

    def external_memory(self, mode, address, size):
        return TABLE <= address < address + size <= LIMIT

    def record(self, mode, address, raw):
        size = len(raw)
        if self.sp - STACK_BYTES <= address and address + size <= self.sp:
            self.low = min(address, self.low)
            if mode == "w":
                self.written.update(range(address, address + size))
            elif not self.written.issuperset(range(address, address + size)):
                self.fail(address, size)
        elif not self.external_memory(mode, address, size):
            self.fail(address, size)
        for j in range(0, size, 8):
            part = raw[j:j + 8]
            self.accesses.append([mode, self.pc, address + j, len(part), part.hex()])
            self.steps.append(self.step[1])

    def fail(self, address, size):
        self.failed_beat = address, size
        raise KeyError(hex(self.pc), hex(address), size)

    def read(self, address, size):
        try:
            raw = bytes(self.cells[address + j] for j in range(size))
        except KeyError:
            self.fail(address, size)
        self.record("r", address, raw)
        return raw

    def write(self, address, raw):
        self.record("w", address, raw)
        self.cells.update(enumerate(raw, address))

    def emit(self, row):
        _, pc, kind, word, address, a, b, value = row
        if (kind, address) != (3, 0) or self.arch.events[-1] != [pc, word, a, b, value]:
            return False
        self.emitted += 1
        return True

    def atomic_end(self):
        pass


def original(c, words, ops, *, bus_type=Bus):
    engine = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    engine.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
    arch = Architecture(c, ops, bus_type.callback)
    bus = bus_type(c, arch)
    pages = {pc & ~4095 for pc in words} | {c["stop_pc"] & ~4095}
    pages.update(a & ~4095 for a in bus.cells)
    for page in pages:
        engine.mem_map(page, 4096)
    for pc, raw in words.items():
        engine.mem_write(pc, raw)
    for reg, value in zip(GPR, c["registers"]):
        engine.reg_write(reg, value)
    engine.reg_write(ar.UC_ARM64_REG_SP, c["sp"])
    engine.reg_write(ar.UC_ARM64_REG_NZCV, c["initial_nzcv"])
    for j in range(32):
        raw = bytes.fromhex(c["initial_q"][32*j:32*j+32])
        engine.reg_write(ar.UC_ARM64_REG_Q0 + j, int.from_bytes(raw, "little"))
    trace = []
    sites = {pc: op.mnemonic for pc, op in ops.items() if op.mnemonic in SPECIAL}

    def instruction(u, pc, size, user):
        assert pc in words and size == 4, hex(pc)
        bus.pc, bus.step = pc, (1, len(trace))
        trace.append(pc)
        if pc not in sites:
            return
        word = int.from_bytes(words[pc], "little")
        if sites[pc] == "blraa":
            pointer = u.reg_read(GPR[(word >> 5) & 31])
            modifier = u.reg_read(GPR[word & 31])
            dest = arch.operation(pc, word, pointer, modifier)
            u.reg_write(GPR[30], pc + 4)
        else:
            value = arch.operation(pc, word, u.reg_read(GPR[30]), u.reg_read(ar.UC_ARM64_REG_SP))
            dest = value
            if sites[pc] == "pacibsp":
                u.reg_write(GPR[30], value)
                dest = pc + 4
        u.reg_write(ar.UC_ARM64_REG_PC, dest)

    def read(u, kind, address, size, value, user):
        u.mem_write(address, bus.read(address, size))

    def write(u, kind, address, size, value, user):
        assert size <= 8
        bus.write(address, (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little"))

    engine.hook_add(uc.UC_HOOK_CODE, instruction)
    engine.hook_add(uc.UC_HOOK_MEM_READ, read)
    engine.hook_add(uc.UC_HOOK_MEM_WRITE, write)
    engine.emu_start(c["entry"], c["stop_pc"], count=MAX_STEPS)
    assert engine.reg_read(ar.UC_ARM64_REG_PC) == c["stop_pc"]
    q = b"".join(engine.reg_read(ar.UC_ARM64_REG_Q0 + j).to_bytes(16, "little") for j in range(32))
    frame = dict(x=[engine.reg_read(r) for r in GPR], sp=engine.reg_read(ar.UC_ARM64_REG_SP),
                 pc=c["stop_pc"], nzcv=engine.reg_read(ar.UC_ARM64_REG_NZCV) >> 28, q=q.hex())
    assert frame["sp"] == c["sp"] and frame["x"][19:30] == c["registers"][19:30]
    return dict(
        status=0, stop=c["stop_pc"], strict=[], pending=[], instructions=len(trace), trace=trace,
        initial_frame=dict(x=c["registers"], sp=c["sp"], pc=c["entry"], nzcv=c["initial_nzcv"] >> 28,
                           q=c["initial_q"]),
        frame=frame, architecture=c["architecture"], architecture_events=arch.events,
        accesses=bus.accesses, blocks=cpu.blocks(bus.cells), stack_low=bus.low,
    )


def effects(op, saved_pairs):
    def index(r):
        name = op.reg_name(r)
        if name in ("sp", "wsp", "nzcv", "wzr", "xzr"):
            return None
        if name in ("fp", "lr"):
            return 29 if name == "fp" else 30
        assert name[0] in "xwqdv" and name[1:].isdigit(), name
        return int(name[1:]) + (32 if name[0] in "qdv" else 0)

    def mask(regs):
        return sum(1 << i for i in {index(r) for r in regs} if i is not None)

    reads, writes = op.regs_access()
    read, written = mask(reads), mask(writes)
    if op.mnemonic == "ret":
        read |= 1 << 30
    pair = ()
    if any(op.address in group for group in saved_pairs):
        assert op.mnemonic in ("stp", "ldp") and "[sp," in op.op_str
        pair = tuple(index(operand.reg) for operand in op.operands[:2])
        if op.mnemonic == "stp":
            read &= ~mask(operand.reg for operand in op.operands[:2])
    return read, written, pair


def shadow(c, ops, trace, bus):
    # bit 0..30 denotes X0..X30, bit 32..63 denotes Q0..Q31.
    # Only the actual SP-relative prologue and epilogue may transport
    # an unknown word. A write to a reused slot kills the old tag.
    assert c["nzcv_known"] and all(tag in (0, j + 1) for j, tag in enumerate(c["origin"]))
    unknown = (~c["known_mask"] & 0x7FFFFFFF) | ((~c["q_known_mask"] & 0xFFFFFFFF) << 32)
    tags = {a: (origin, offset) for a, origin, offset in c["unknown_memory"]}
    decoded = {pc: effects(ops[pc], bus.saved_pairs) for pc in set(trace)}
    cursor = 0
    for step, pc in enumerate(trace):
        read, written, pair = decoded[pc]
        assert not (read & unknown), ("opaque operand", hex(pc), hex(read & unknown))
        unknown &= ~written
        first = cursor
        while cursor < len(bus.steps) and bus.steps[cursor] == step:
            row = bus.accesses[cursor]
            mode, address, width = row[0], row[2], row[3]
            assert row[1] == pc
            tag = 0
            if pair:
                reg = pair[cursor - first]
                assert width == 8 and address < c["sp"]
                if mode == "w" and unknown & (1 << reg):
                    tag = reg + 1
            if address < c["sp"]:
                if mode == "r":
                    parts = [tags.get(address + i) for i in range(width)]
                    if any(parts):
                        assert pair and parts == [(reg + 1, i) for i in range(8)]
                        tag = reg + 1
                        unknown |= 1 << reg
                else:
                    for i in range(width):
                        if tag:
                            tags[address + i] = (tag, i)
                        else:
                            tags.pop(address + i, None)
            row.append(tag)
            cursor += 1
        if pair:
            assert cursor - first == 2
    assert cursor == len(bus.accesses)
    return unknown, [[a, *v] for a, v in sorted(tags.items())]


def reference(c, ops, so, *, bus_type=Bus):
    abi = load_abi(Path(__file__).resolve().parents[3] / "recovered-artifacts")
    arch = Architecture(c, ops, bus_type.callback)
    bus = bus_type(c, arch)
    frame = abi.Frame()
    frame.x[:] = c["registers"]
    frame.pc, frame.sp, frame.nzcv = c["entry"], c["sp"], c["initial_nzcv"] >> 28
    C.memmove(frame.q, bytes.fromhex(c["initial_q"]), 512)
    engine = abi.Native(bus, arch, frame, so)
    stop = engine.run(c["stop_pc"])
    assert stop is None and frame.error == 0 and frame.pc == c["stop_pc"], (stop, hex(frame.pc))
    assert frame.sp == c["sp"] and list(frame.x)[19:30] == c["registers"][19:30]
    assert bus.emitted == len(arch.events)
    count = engine.library.r77_current_step()
    trace = (C.c_uint64 * MAX_STEPS).in_dll(engine.library, "startup_pc")[:count]
    unknown, tags = shadow(c, ops, trace, bus)
    q_mask = ~unknown >> 32 & 0xFFFFFFFF
    state = dict(
        cpu=dict(x=list(frame.x), sp=frame.sp, nzcv=frame.nzcv, sp_known=1, nzcv_known=1,
                 q=list(struct.unpack("<64Q", bytes(frame.q))), known_mask=~unknown & 0x7FFFFFFF,
                 q_known=int(q_mask == 0xFFFFFFFF)),
        origin=[j + 1 if unknown & (1 << j) else 0 for j in range(31)], q_known_mask=q_mask,
    )
    return dict(
        status=0, result=dict(stop=frame.pc, status=0), strict=[], state=state, trace=trace,
        accesses=bus.accesses, blocks=cpu.blocks(bus.cells), unknown_memory=tags,
        architecture=c["architecture"], architecture_events=arch.events, stack_low=bus.low,
    )


def compare(tc, cc, target, own, co):
    assert target["trace"] == own["trace"] and target["stack_low"] == own["stack_low"]
    report = phys.compare_state(cc, target, own, co / "difference.json", target_input=tc)

    def records(blocks):
        raw = cpu.read(memory(blocks), TABLE, LIMIT - TABLE)
        return list(struct.iter_unpack("<IIQQ", raw))

    before, after = records(cc["blocks"]), records(own["blocks"])
    assert Counter(before) == Counter(after) and before != after
    assert all(left[:2] <= right[:2] for left, right in zip(after, after[1:]))
    trace = own["trace"]
    assert len(own["architecture_events"]) == trace.count(CMP) + 2 * trace.count(SORT)
    report.update(
        entry=hex(SORT), stop=hex(RETURN), records=len(after), qsort_calls=trace.count(SORT),
        comparisons=trace.count(CMP), distinct_instructions=len(set(trace)),
        deepest_stack_access=cc["sp"] - own["stack_low"], first_key=after[0][:2],
        last_key=after[-1][:2], native_boot_admission=False,
    )
    save(co / "checks.json", report)
    print("qsort", report["status"], report["new_original_words"], report["comparisons"],
          report["ordered_accesses"], report["stop"])
    return report
