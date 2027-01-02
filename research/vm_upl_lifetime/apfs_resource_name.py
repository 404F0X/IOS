"""21G93 APFS resource-name snprintf: original words and same-Bus C map."""
from __future__ import annotations

import copy
import ctypes as C
import gzip
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import unicorn as uc
from unicorn import arm64_const as ar

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from research.recovery.rebind_21g93 import KC, commands

B = 0xFFFFFE0000000000
Q = HERE.parents[3]
ARTIFACTS = HERE.parents[2] / "recovered-artifacts"
KERNEL = ARTIFACTS / "firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
SOURCE_MAP = Q / "typed-data-heap-init/map"
OUTPUT = Q / "sptm-boot-region-transition-live/apfs-resource-name"
ENTRY, PRINT, PUT, FORMAT, FALLBACK, SUFFIX = [B + n for n in (
    0x8497994, 0x8036178, 0x84979F8, 0x797235A, 0x797234A, 0x79716F9)]
GUARD, TRUNCATE = B + 0xAB4D000, B + 0xAB51E58
BUFFER, STACK, NAME, RETURN = [B + n for n in (0x17C00000, 0x17C10000, 0x17C20000, 0x17CFF000)]
SP, CAPACITY, LIMIT = STACK + 0x7F00, 1024, 100000
GPR = list(range(ar.UC_ARM64_REG_X0, ar.UC_ARM64_REG_X0 + 29)) + [ar.UC_ARM64_REG_X29, ar.UC_ARM64_REG_X30]
WRAPPER = [0xD503237F, 0xD100C3FF, 0xA9027BFD, 0x910083FD, 0x910043A8,
    0xA90083E8, 0xF9000FE1, 0x90000010, 0x9127E210, 0xD295CAD1,
    0xDAC10230, 0x910043A1, 0x910043E3, 0xAA0203E0, 0xAA1003E2,
    0x52800144, 0x52800005, 0x97EE79E8, 0xF9400FE8, 0xB4000068,
    0xF9400BE8, 0x3900011F, 0xA9427BFD, 0x9100C3FF, 0xD65F0FFF]
U = C.c_uint64
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, C.POINTER(U))
Write = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, U)
Action = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint, U, U, C.POINTER(U))


class Bus(C.Structure):
    _fields_ = [("opaque", C.c_void_p), ("read", Read), ("physical", Read),
                ("write", Write), ("action", Action)]


class State(C.Structure):
    _fields_ = [("x", U * 31), ("sp", U), ("pc", U), ("nzcv", U), ("q", U * 64)]


class Result(C.Structure):
    _fields_ = [(name, U) for name in
        "value stop missing width reads writes actions retired".split()] + [
        ("status", C.c_uint), ("returned", C.c_uint)]


def load(path):
    path = Path(path)
    with (gzip.open(path, "rt") if path.suffix == ".gz" else path.open()) as stream:
        return json.load(stream)


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with (gzip.open(path, "wt") if path.suffix == ".gz" else path.open("w")) as stream:
        json.dump(value, stream, indent=None if path.suffix == ".gz" else 2)
        stream.write("\n")


def constant(k, address, width):
    """Read a matching KC section; report file data versus S_ZEROFILL."""
    for member, image in k.members.items():
        for cmd, offset, _ in commands(k.raw, image["header"]):
            if cmd != 0x19:
                continue
            count, = struct.unpack_from("<I", k.raw, offset + 64)
            for index in range(count):
                row = struct.unpack_from("<16s16sQQIIIIIIII", k.raw, offset + 72 + index * 80)
                section, segment, va, size, file = row[:5]
                if not va <= address < address + width <= va + size:
                    continue
                zero = row[8] & 0xFF in (1, 12, 18)
                file_offset = None if zero else file + address - va
                data = bytes(width) if zero else k.raw[file_offset:file_offset + width]
                assert len(data) == width
                return data, dict(address=address, bytes=width, member=member,
                    segment=segment.rstrip(b"\0").decode(), section=section.rstrip(b"\0").decode(),
                    file_offset=file_offset, zero_fill=zero, data=data.hex())
    raise ValueError(("constant not backed by matching KC section", hex(address), width))


def build(kernel: Path, source_map: Path, out: Path):
    """Build one reusable full-frame C snprintf library from existing code."""
    kernel, source_map, out = Path(kernel), Path(source_map), Path(out)
    directory = out / "map"
    directory.mkdir(parents=True, exist_ok=True)
    k = KC(kernel)
    old = load(source_map / "source-receipt.json")
    spans = {"doprnt": (PRINT, B + 0x8036F18), "snprintf_putc": (PUT, B + 0x8497A28)}
    functions = [copy.deepcopy(row) for row in old["functions"] if row["name"] in spans]
    assert {row["name"] for row in functions} == set(spans)
    words = {}
    for function in functions:
        lo, hi = spans[function["name"]]
        rows = function["words"]
        assert {int(row[0], 16) for row in rows} == set(range(lo, hi, 4))
        for row in rows:
            pc, raw = int(row[0], 16), bytes.fromhex(row[1])
            assert k.word(pc)[0] == raw, ("existing formatter word", hex(pc))
            words[pc] = raw
        function.update(code_reused_from=str(source_map), RAM_reused=False)
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    wrapper = []
    for index, expected in enumerate(WRAPPER):
        pc = ENTRY + index * 4
        raw, _ = k.word(pc)
        assert int.from_bytes(raw, "little") == expected, hex(pc)
        instruction = next(cs.disasm(raw, pc))
        wrapper.append([hex(pc), raw.hex(), instruction.mnemonic, instruction.op_str])
        words[pc] = raw
    functions.insert(0, dict(name="snprintf", entry=hex(ENTRY), end=hex(PUT), words=wrapper,
        implementation=str(HERE / "apfs_resource_name_snprintf.inc")))
    lifted = (source_map / "lifted.inc").read_text()
    matches = list(re.finditer(r"^case (0x[0-9a-f]+)ULL:", lifted, re.M))
    cases = {int(match[1], 16): lifted[match.start():matches[index + 1].start()
        if index + 1 < len(matches) else len(lifted)] for index, match in enumerate(matches)}
    body = "".join(cases[pc] for pc in sorted(words) if not ENTRY <= pc < PUT)
    body += (HERE / "apfs_resource_name_snprintf.inc").read_text()
    (directory / "lifted.inc").write_text(body)
    (directory / "map.h").write_bytes((source_map / "map.h").read_bytes())
    source = (source_map / "map.c").read_text()
    assert source.count("Machine m={0},*s=&m;") == source.count("return rc?-1:0;") == 1
    source = "#include <stdlib.h>\n" + source.replace(
        "Machine m={0},*s=&m;", "Machine *s=calloc(1,sizeof(*s));if(!s)return -1;").replace(
        "return rc?-1:0;", "free(s);return rc?-1:0;")
    assert source.count("typedef uint64_t U;") == source.count("switch(s->pc){") == 1
    source = source.replace("typedef uint64_t U;", f"typedef uint64_t U;U apfs_resource_name_pc[{LIMIT}];").replace(
        "switch(s->pc){", "apfs_resource_name_pc[step]=s->pc;switch(s->pc){")
    (directory / "map.c").write_text(source)
    library = directory / "reference.so"
    command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
        "-shared", "-fPIC", str(directory / "map.c"), str(HERE / "apfs_resource_name.c"), "-o", str(library)]
    completed = subprocess.run(command, capture_output=True, text=True)
    (directory / "build.log").write_text(completed.stdout + completed.stderr)
    assert completed.returncode == 0, completed.stderr
    receipt = dict(build="21G93", kernel=str(kernel), functions=functions,
        same_Bus_full_frame=True, host_printf_used=False, prefix_guest_reexecuted=0,
        public_State_bytes=C.sizeof(State), public_Result_bytes=C.sizeof(Result),
        map_Frame_bytes=800, code_asset=str(source_map), command=command)
    save(directory / "source-receipt.json", receipt)
    ops = {pc: next(cs.disasm(raw, pc)) for pc, raw in words.items()}
    return k, library, words, ops, receipt


def cases(k):
    constants = []
    for address, expected in [(FORMAT, b"%s%s\0"), (FALLBACK, b"NO-NAME\0"),
                              (SUFFIX, b"/..namedfork/rsrc\0")]:
        data, proof = constant(k, address, len(expected))
        assert data == expected
        constants.append(proof)
    for address, width in [(B + 0x8036F18, (14 + 38 + 121) * 4),
                           (B + 0x704F6AE, 32), (B + 0x7029810, 16), (TRUNCATE, 4)]:
        _, proof = constant(k, address, width)
        constants.append(proof)
    assert constants[-1]["zero_fill"] and bytes.fromhex(constants[-1]["data"]) == bytes(4)
    result = []
    for name, basename, pointer, origin in [
        ("default-resource-name", b"NO-NAME", FALLBACK, "matching-KC literal"),
        ("software-utf8-resource-name", "普通文件.txt".encode("utf-8"), NAME, "explicit software UTF-8 caller bytes")]:
        blocks = [dict(address=BUFFER, data=(b"\xCC" * CAPACITY).hex()),
                  dict(address=STACK, data=(b"\xCC" * 0x8000).hex()),
                  dict(address=GUARD, data=struct.pack("<Q", 0x7139A2B4C5D6E807).hex())]
        blocks.extend(dict(address=row["address"], data=row["data"]) for row in constants)
        if pointer == NAME:
            blocks.append(dict(address=NAME, data=(basename + b"\0").hex()))
        stack = bytearray.fromhex(blocks[1]["data"])
        struct.pack_into("<QQ", stack, SP - STACK, pointer, SUFFIX)
        blocks[1]["data"] = stack.hex()
        registers = [0x5500000000000000 + index * 0x101 for index in range(31)]
        registers[:3] = [BUFFER, CAPACITY, FORMAT]
        registers[30] = RETURN
        result.append(dict(name=name, entry=ENTRY, registers=registers, sp=SP, stop_pc=RETURN,
            initial_nzcv=6 << 28, initial_q=bytes((index * 29 + 7) & 255 for index in range(512)).hex(),
            blocks=blocks, writable=[[BUFFER, BUFFER + CAPACITY], [STACK, STACK + 0x8000]],
            expected=(basename + b"/..namedfork/rsrc").hex(), basename_origin=origin,
            constants=constants, architecture=dict(model="Unicorn ARM64 MAX", PSTATE_mode=4,
                sctlr_el1=0, PAuth="explicit inactive software function ABI", MMU=False),
            software_canary=dict(address=GUARD, value=0x7139A2B4C5D6E807,
                origin="explicit software caller-global input"),
            actual_main=False, function_ABI=True, APFS_caller_connected=False,
            filename_semantics="NUL-terminated byte strings; UTF-8 bytes copied without transcoding"))
    return result


def state_from_case(case):
    state = State()
    state.x[:] = case["registers"]
    state.sp, state.pc, state.nzcv = case["sp"], case["entry"], case["initial_nzcv"] >> 28
    state.q[:] = struct.unpack("<64Q", bytes.fromhex(case["initial_q"]))
    return state


def state_json(state):
    return dict(x=list(state.x), sp=state.sp, pc=state.pc, nzcv=state.nzcv,
                q=b"".join(value.to_bytes(8, "little") for value in state.q).hex())


def architecture_kind(word):
    if word == 0xD503237F:
        return 17
    if word == 0xD65F0FFF:
        return 18
    if word == 0xDAC10230:
        return 21
    if word & 0xFFFFFC00 == 0xD73F0800:
        return 23
    return None


def configure(cpu):
    cpu.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
    cpu.reg_write(ar.UC_ARM64_REG_PSTATE, 4)
    cpu.cpr_write(3, 0, 1, 0, 0, 0)
    assert cpu.cpr_read(3, 0, 1, 0, 0) == 0


class Architecture:
    """Execute each declared inactive-PAuth operation on a software CPU."""
    def __init__(self, words):
        self.words, self.events = words, []
        self.cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        configure(self.cpu)
        self.cpu.mem_map(0x200000, 0x1000)

    def call(self, kind, pc, pointer, modifier):
        raw = self.words[pc]
        word = int.from_bytes(raw, "little")
        assert architecture_kind(word) == kind
        cpu = self.cpu
        if kind in (17, 18):
            cpu.reg_write(ar.UC_ARM64_REG_LR, pointer)
            cpu.reg_write(ar.UC_ARM64_REG_SP, modifier)
        elif kind == 21:
            cpu.reg_write(GPR[word & 31], pointer)
            cpu.reg_write(GPR[(word >> 5) & 31], modifier)
        else:
            cpu.reg_write(GPR[(word >> 5) & 31], pointer)
            cpu.reg_write(GPR[word & 31], modifier)
        cpu.mem_write(0x200000, raw)
        cpu.ctl_remove_cache(0x200000, 0x200004)
        try:
            cpu.emu_start(0x200000, 0, count=1)
        except uc.UcError:
            if kind not in (18, 23) or cpu.reg_read(ar.UC_ARM64_REG_PC) != pointer:
                raise
        value = cpu.reg_read(ar.UC_ARM64_REG_PC if kind in (18, 23) else
                             ar.UC_ARM64_REG_LR if kind == 17 else GPR[word & 31])
        self.events.append([pc, word, pointer, modifier, value])
        return value


class Memory:
    def __init__(self, case):
        self.case, self.cells, self.accesses = case, {}, []
        for block in case["blocks"]:
            for offset, value in enumerate(bytes.fromhex(block["data"])):
                address = block["address"] + offset
                assert address not in self.cells or self.cells[address] == value
                self.cells[address] = value

    def read(self, pc, address, width):
        data = bytes(self.cells[address + offset] for offset in range(width))
        self.record("r", pc, address, data)
        return data

    def write(self, pc, address, data):
        assert any(lo <= address < address + len(data) <= hi for lo, hi in self.case["writable"])
        assert all(address + offset in self.cells for offset in range(len(data)))
        self.cells.update(enumerate(data, address))
        self.record("w", pc, address, data)

    def record(self, mode, pc, address, data):
        for offset in range(0, len(data), 8):
            part = data[offset:offset + 8]
            self.accesses.append([mode, pc, address + offset, len(part), part.hex()])

    def blocks(self):
        return [dict(address=block["address"], data=bytes(self.cells[block["address"] + offset]
            for offset in range(len(bytes.fromhex(block["data"])))).hex()) for block in self.case["blocks"]]


def original(case, words, ops):
    """Execute only this new snprintf ABI, including its actual PAuth words."""
    cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    configure(cpu)
    memory = Memory(case)
    pages = ({address & ~0xFFF for address in memory.cells}
             | {pc & ~0xFFF for pc in words} | {case["stop_pc"] & ~0xFFF})
    for page in pages:
        cpu.mem_map(page, 0x1000)
    for pc, raw in words.items():
        cpu.mem_write(pc, raw)
    for reg, value in zip(GPR, case["registers"], strict=True):
        cpu.reg_write(reg, value)
    for index in range(32):
        cpu.reg_write(ar.UC_ARM64_REG_Q0 + index, int.from_bytes(
            bytes.fromhex(case["initial_q"])[index * 16:index * 16 + 16], "little"))
    cpu.reg_write(ar.UC_ARM64_REG_SP, case["sp"])
    cpu.reg_write(ar.UC_ARM64_REG_NZCV, case["initial_nzcv"])
    cpu.reg_write(ar.UC_ARM64_REG_PC, case["entry"])
    accesses, events, trace = memory.accesses, [], []

    def hook(_, access, address, width, value, unused):
        pc = cpu.reg_read(ar.UC_ARM64_REG_PC)
        if access == uc.UC_MEM_READ:
            cpu.mem_write(address, memory.read(pc, address, width))
        else:
            memory.write(pc, address, (value & ((1 << (width * 8)) - 1)).to_bytes(width, "little"))

    cpu.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, hook)
    for _ in range(LIMIT):
        pc = cpu.reg_read(ar.UC_ARM64_REG_PC)
        if pc == case["stop_pc"]:
            break
        if pc not in words:
            raise ValueError(("new unsupported original callee/PC", hex(pc)))
        word = int.from_bytes(words[pc], "little")
        kind = architecture_kind(word)
        pointer = modifier = None
        if kind in (17, 18):
            pointer, modifier = cpu.reg_read(ar.UC_ARM64_REG_LR), cpu.reg_read(ar.UC_ARM64_REG_SP)
        elif kind == 21:
            pointer, modifier = cpu.reg_read(GPR[word & 31]), cpu.reg_read(GPR[(word >> 5) & 31])
        elif kind == 23:
            pointer, modifier = cpu.reg_read(GPR[(word >> 5) & 31]), cpu.reg_read(GPR[word & 31])
        cpu.emu_start(pc, 0, count=1)
        trace.append(pc)
        if kind:
            value = cpu.reg_read(ar.UC_ARM64_REG_PC if kind in (18, 23) else
                ar.UC_ARM64_REG_LR if kind == 17 else GPR[word & 31])
            events.append([pc, word, pointer, modifier, value])
    else:
        raise RuntimeError("new resource-name original instruction budget exhausted")
    frame = dict(x=[cpu.reg_read(reg) for reg in GPR], sp=cpu.reg_read(ar.UC_ARM64_REG_SP),
        pc=cpu.reg_read(ar.UC_ARM64_REG_PC), nzcv=cpu.reg_read(ar.UC_ARM64_REG_NZCV) >> 28,
        q=b"".join(cpu.reg_read(ar.UC_ARM64_REG_Q0 + index).to_bytes(16, "little") for index in range(32)).hex())
    return dict(status=0, stop=frame["pc"], instructions=len(trace), trace=trace, frame=frame,
        accesses=accesses, architecture_events=events, blocks=memory.blocks(),
        initial_frame=state_json(state_from_case(case)), target_saved_before_C=True,
        actual_main=case.get("actual_main", False), function_ABI=case.get("function_ABI", True),
        APFS_caller_connected=case.get("APFS_caller_connected", False))


def reference(library, case, words):
    """Reusable Python adapter around the public same-Bus C entry."""
    lib = C.CDLL(str(Path(library).resolve()))
    lib.apfs_resource_name_reference.argtypes = [C.POINTER(Bus), U, C.POINTER(State), U,
                                               C.POINTER(Result), C.POINTER(State)]
    memory, architecture, strict, errors = Memory(case), Architecture(words), [], []

    @Read
    def read(_, pc, address, width, out):
        try:
            out[0] = int.from_bytes(memory.read(pc, address, width), "little")
            return 1
        except Exception as error:
            errors.append(str(error)); strict.append([1, pc, address, width]); return 0

    @Write
    def write(_, pc, address, width, value):
        try:
            memory.write(pc, address, value.to_bytes(width, "little"))
            return 1
        except Exception as error:
            errors.append(str(error)); strict.append([2, pc, address, width]); return 0

    @Action
    def action(_, kind, pc, pointer, out):
        try:
            out[0] = architecture.call(kind, pc, pointer, out[0])
            return 1
        except Exception as error:
            errors.append(str(error)); strict.append([3, pc, int.from_bytes(words[pc], "little"), 0]); return 0

    bus = Bus(None, read, read, write, action)
    initial, final, result = state_from_case(case), State(), Result()
    lib.apfs_resource_name_reference(C.byref(bus), case["entry"], C.byref(initial), case["stop_pc"],
                                    C.byref(result), C.byref(final))
    trace = list((U * LIMIT).in_dll(lib, "apfs_resource_name_pc")[:result.retired])
    return dict(status=result.status, stop=result.stop, result={name: getattr(result, name)
        for name, _ in Result._fields_}, frame=state_json(final), trace=trace,
        accesses=memory.accesses, architecture_events=architecture.events, strict=strict, errors=errors,
        blocks=memory.blocks(), actual_main=case.get("actual_main", False),
        function_ABI=case.get("function_ABI", True),
        APFS_caller_connected=case.get("APFS_caller_connected", False))


def compare(case, target, own, out):
    differences = {key: dict(original=target[key], C=own[key]) for key in
        ("frame", "trace", "accesses", "architecture_events", "blocks") if target[key] != own[key]}
    save(Path(out) / "difference.json", differences)
    assert not differences, list(differences)
    assert not own["status"] and not own["strict"] and not own["errors"]
    assert own["result"]["returned"] and own["result"]["retired"] == target["instructions"]
    assert target["frame"]["sp"] == case["sp"]
    assert target["frame"]["x"][19:30] == case["registers"][19:30]
    cells = {block["address"] + offset: value for block in own["blocks"]
             for offset, value in enumerate(bytes.fromhex(block["data"]))}
    buffer, capacity = case["registers"][:2]
    expected = bytes.fromhex(case["expected"])
    assert len(expected) < capacity
    initial = Memory(case).cells
    actual = bytes(cells[buffer + offset] for offset in range(capacity))
    untouched = bytes(initial[buffer + offset] for offset in range(len(expected) + 1, capacity))
    assert actual == expected + b"\0" + untouched
    assert target["frame"]["x"][0] == len(expected)
    assert target["stop"] == case["stop_pc"]
    return dict(name=case["name"], status="PASS_FULL_FRAME_RAM_ORDERED_ACCESSES",
        new_original_words=target["instructions"], ordered_accesses=len(target["accesses"]),
        architecture_helpers=len(target["architecture_events"]), output=expected.decode("utf-8"),
        returned_bytes=len(expected), output_bytes_including_NUL=len(expected) + 1,
        stop=hex(target["stop"]), all_GPR_SIMD_SP_PC_NZCV=True, whole_declared_RAM=True,
        utf8_transcoding=False, host_printf_used=False,
        APFS_caller_connected=case.get("APFS_caller_connected", False),
        actual_main=case.get("actual_main", False), function_ABI=case.get("function_ABI", True),
        old_guest_scopes_reexecuted=0)


def run(kernel=KERNEL, source_map=SOURCE_MAP, output=OUTPUT):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    save(output / "experiment.json", dict(
        hypothesis="actual snprintf %s%s copies fallback/explicit UTF-8 basename and KC resource suffix byte for byte",
        expected="complete same-Bus return with matching whole CPU/RAM/ordered accesses; UTF-8 count is bytes",
        reject="any new callee/input, changed old scope, host formatting, or mismatched state/access",
        function_ABI=True, actual_main=False, APFS_caller_connected=False,
        software_global_input="explicit canary; first-lifecycle truncation scalar from KC S_ZEROFILL",
        old_guest_scopes_reexecuted=0))
    k, library, words, ops, _ = build(kernel, source_map, output)
    inputs = cases(k)
    save(output / "inputs.json.gz", inputs)
    rows = []
    for case in inputs:
        folder = output / case["name"]
        folder.mkdir(exist_ok=True)
        path = folder / "target.json.gz"
        if not path.exists():
            save(path, original(case, words, ops))
        target = load(path)
        own = reference(library, case, words)
        save(folder / "C.json.gz", own)
        rows.append(compare(case, target, own, folder))
    report = dict(status="PASS_APFS_RESOURCE_NAME_SNPRINTF", rows=rows,
        new_original_words=sum(row["new_original_words"] for row in rows),
        library=str(library), old_guest_scopes_reexecuted=0, actual_main=False,
        function_ABI=True, APFS_caller_connected=False)
    save(output / "checks.json", report)
    print(json.dumps(report, ensure_ascii=False), flush=True)
    return report
