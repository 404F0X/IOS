"""Only the new86660 leaf: source binding, strict builds and direct ISA/C checks.

No main/qsort/ancestor guest scope is executed. The parent checker owns the
actual88-row6D014 invocation and this recipient's signed comparator pointer.
"""
from __future__ import annotations

import argparse
import ctypes as C
import json
import struct
import subprocess
from pathlib import Path

import unicorn as uc
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
Q = ROOT.parents[1]
P = ROOT.parent / "recovered-artifacts"
B = 0xFFFFFFF027000000
ENTRY = B + 0x86660
RETURN = 0x110000
ARRAY = 0x2000000
U = C.c_uint64
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, C.POINTER(U))
Write = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, U)
Action = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint, U, U, C.POINTER(U))


class Bus(C.Structure):
    _fields_ = [("opaque", C.c_void_p), ("read", Read), ("physical", Read),
                ("write", Write), ("action", Action)]


class Call(C.Structure):
    _fields_ = [("pc", U), ("target", U), ("arguments", U * 8),
                ("defined_argument_mask", U), ("return_pc", U)]


class State(C.Structure):
    _fields_ = [("x", U * 31), ("known_mask", U), ("sp", U),
                ("nzcv", U), ("sp_known", C.c_uint), ("nzcv_known", C.c_uint)]


class Result(C.Structure):
    _fields_ = [("pending", Call)] + [(n, U) for n in
        "value stop missing width reads writes actions comparisons swaps sort_calls".split()] + [
        ("status", C.c_uint), ("returned", C.c_uint)]


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n")


def bind_source(out):
    path = P / "firmware/sptm.t8132.release.im4p.payload"
    raw = path.read_bytes()
    assert raw[:4] == b"\xcf\xfa\xed\xfe"
    cursor = 32
    segment = None
    for _ in range(struct.unpack_from("<I", raw, 16)[0]):
        cmd, size = struct.unpack_from("<II", raw, cursor)
        if cmd == 0x19:
            name, va, _, offset, file_size = struct.unpack_from("<16sQQQQ", raw, cursor + 8)
            if va <= ENTRY and ENTRY + 52 <= va + file_size:
                pos = offset + ENTRY - va
                code = raw[pos:pos + 52]
                segment = dict(name=name.rstrip(b"\0").decode(), file_offset=pos)
        cursor += size
    assert segment is not None
    expected = [0xd503245f, 0xa9402828, 0xf9400009, 0x8b08014a,
                0xeb09015f, 0x540000c9, 0xf940040a, 0x8b090149,
                0xeb08013f, 0x5a9f83e0, 0xd65f03c0, 0x52800020, 0xd65f03c0]
    assert list(struct.unpack("<13I", code)) == expected
    save(out / "source.json", dict(file=str(path), segment=segment,
         entry=ENTRY, end=ENTRY + 52, words=expected,
         binding="actual archived T8132 SPTM payload bytes", guest_prefix_words=0))
    return code


def build(out):
    names = ["sptm_qsort.c", "sptm_qsort.h", "sptm_qsort_large.c",
             "sptm_qsort_large.h", "sptm_qsort_median.c", "sptm_qsort_median.h",
             Path(__file__).name]
    for name in names:
        target = out / name
        if target.exists():
            assert target.read_bytes() == (HERE / name).read_bytes(), "use a new output directory"
        else:
            target.write_bytes((HERE / name).read_bytes())
    results = []
    # Existing median-only consumers retain their independent link contract.
    for name, sources in [("reference.so", ["sptm_qsort.c", "sptm_qsort_large.c", "sptm_qsort_median.c"]),
                          ("median-standalone.so", ["sptm_qsort_median.c"])]:
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                   "-shared", "-fPIC", "-Wl,--no-undefined"] + [str(HERE / n) for n in sources] + ["-o", str(out / name)]
        proc = subprocess.run(command, capture_output=True, text=True)
        results.append(dict(command=command, returncode=proc.returncode,
                            stdout=proc.stdout, stderr=proc.stderr))
        save(out / "build.json", results)
        assert not proc.returncode, proc.stderr
    lib = C.CDLL(str((out / "reference.so").resolve()))
    fn = lib.vm_sptm_qsort_comparator_state_at_reference
    fn.argtypes = [C.POINTER(Bus), U, U, C.c_void_p, C.POINTER(State), C.POINTER(Result)]
    fn.restype = C.c_int
    return fn


def check(fn, code, name, a, b, expected):
    raw = struct.pack("<QQQ", *a, 0xA5A5A5A5A5A5A5A5) + struct.pack("<QQQ", *b, 0xB6B6B6B6B6B6B6B6)
    state = State()
    state.x[:] = [0x61CC000000000000 + i * 0x10101 for i in range(31)]
    state.x[0], state.x[1], state.x[30] = ARRAY, ARRAY + 24, RETURN
    state.known_mask = (1 << 31) - 1
    state.sp, state.nzcv, state.sp_known, state.nzcv_known = 0x3000000, 6, 1, 1
    original = State.from_buffer_copy(state)
    cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    cpu.mem_map(ENTRY & ~0xFFF, 0x1000)
    cpu.mem_write(ENTRY, code)
    cpu.mem_map(ARRAY, 0x1000)
    cpu.mem_write(ARRAY, raw)
    rid = lambda i: A.UC_ARM64_REG_X0 + i if i < 29 else A.UC_ARM64_REG_X29 if i == 29 else A.UC_ARM64_REG_X30
    for i in range(31):
        cpu.reg_write(rid(i), state.x[i])
    cpu.reg_write(A.UC_ARM64_REG_SP, state.sp)
    cpu.reg_write(A.UC_ARM64_REG_NZCV, state.nzcv << 28)
    original_accesses = []
    trace = []
    def on_read(u, _, address, size, value, opaque):
        del value, opaque
        original_accesses.append([u.reg_read(A.UC_ARM64_REG_PC), address, size,
                                  bytes(u.mem_read(address, size)).hex()])
    cpu.hook_add(uc.UC_HOOK_MEM_READ, on_read)
    cpu.hook_add(uc.UC_HOOK_CODE, lambda _, pc, size, data: trace.append(pc))
    cpu.emu_start(ENTRY, RETURN, count=13)
    assert cpu.reg_read(A.UC_ARM64_REG_PC) == RETURN
    accesses = []
    @Read
    def read(_, pc, address, size, result):
        if not ARRAY <= address <= ARRAY + len(raw) - size:
            return 0
        data = raw[address - ARRAY:address - ARRAY + size]
        result[0] = int.from_bytes(data, "little")
        accesses.append([pc, address, size, data.hex()])
        return 1
    @Write
    def write(*args):
        raise AssertionError(("unexpected write", args))
    @Action
    def action(*args):
        raise AssertionError(("unexpected architecture action", args))
    bus = Bus(None, read, read, write, action)
    result = Result()
    assert fn(C.byref(bus), B, ENTRY, None, C.byref(state), C.byref(result)) == 0
    assert accesses == original_accesses, (name, accesses, original_accesses)
    assert list(state.x) == [cpu.reg_read(rid(i)) for i in range(31)], name
    assert state.nzcv == cpu.reg_read(A.UC_ARM64_REG_NZCV) >> 28, name
    assert state.x[0] == expected and state.sp == original.sp
    assert state.known_mask == original.known_mask and state.sp_known and state.nzcv_known
    assert (result.status, result.reads, result.writes, result.actions, result.comparisons) == (0, len(accesses), 0, 0, 1)
    assert not result.returned and not result.stop and not result.pending.target
    assert bytes(cpu.mem_read(ARRAY, len(raw))) == raw
    return dict(name=name, result=expected, NZCV=state.nzcv,
                words=len(trace), trace=trace, accesses=accesses,
                GPR31_SP_NZCV_and_ordered_reads_equal=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Q / "sptm-qsort-io-comparator")
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    code = bind_source(out)
    fn = build(out)
    cases = [
        ("A-after-B", (0x3005000000, 0x4000), (0x3004000000, 0x10000), 1),
        ("A-end-equals-B-start", (0x3004000000, 0x10000), (0x3004010000, 0x1000), 0xFFFFFFFF),
        ("overlapping", (0x3004000000, 0x10000), (0x3004008000, 0x10000), 0),
        ("empty-identical", (0, 0), (0, 0), 1),
        ("u64-end-wrap", (0x100, 0x20), (0xFFFFFFFFFFFFFFF0, 0x30), 1),
    ]
    rows = [check(fn, code, *case) for case in cases]
    result = dict(status="PASS_SPTM_QSORT_IO_COMPARATOR", cases=rows,
                  original_leaf_words=sum(r["words"] for r in rows),
                  old_guest_scopes_reexecuted=0, whole_qsort_executions=0,
                  new_helpers=[], new_architecture_actions=[])
    save(out / "checks.json", result)
    print(json.dumps(dict(status=result["status"], cases=len(rows),
                         original_leaf_words=result["original_leaf_words"], output=str(out))))


if __name__ == "__main__":
    main()
