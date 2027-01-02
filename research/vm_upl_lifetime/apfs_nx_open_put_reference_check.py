"""Project vnode_put after the ordinary block-device open rejection."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from unicorn import (Uc, UcError, UC_ARCH_ARM64, UC_HOOK_MEM_INVALID,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_ARM)
from unicorn.arm64_const import (UC_CPU_ARM64_MAX, UC_ARM64_REG_PC,
                                 UC_ARM64_REG_TPIDR_EL1, UC_ARM64_REG_X0,
                                 UC_ARM64_REG_X19, UC_ARM64_REG_X20)

from apfs_nx_media_open_reference_check import KERNELS
import apfs_nx_vnode_open_reference_check as opening

HERE = Path(__file__).resolve().parent
LIVE, B, LEVEL = opening.LIVE, opening.BASE, opening.DEALLOC_LEVEL
LEVEL_PC = B + 0x819e1e8
QUEUE_LOCK = B + 0xabec9f8
LIST_LINK_READ = B + 0x819f2fc
RETURNED, NEED_LEVEL, NEED_QUEUE = range(1, 4)
PAGE = 4096

# Run the normal native bodies between their call/return boundaries. Adjacent
# windows share registers and memory, including the context result and owner.
PREFIX = (
    (0x81a1b38, 0x81a1b88),  # spin-lock and hold
    (0x8090b00, 0x8090b74),  # vfs_context_current
    (0x819e580, 0x819e6b4),  # last-reference conditions and flag clear
    (0x802cc24, 0x802cc70),  # spin-to-mutex conversion
    (0x807f06c, 0x807f114),  # deferred turnstile update
    (0x819e6b8, 0x819e7c4),  # I/O decrement
    (0x819f2f4, 0x819f308),  # already-listed guard
    (0x81a1b8c, 0x81a1b94),  # drop-and-unlock call arguments
    (0x819e1cc, 0x819e1e8),  # hold drop
)
SUFFIX = (
    (0x819e1e8, 0x819e278),  # dealloc level read and ordinary unlock
    (0x81a1b98, 0x81a1b9c),  # vnode_put result
)


def bind(lib):
    model = lib.apfs_nx_open_put_reference
    model.argtypes = [C.POINTER(opening.OpenInput), opening.READ, opening.WRITE, C.c_void_p]
    model.restype = C.c_int


def input_with_level(state, level):
    backing = state.copy()
    if level is not None:
        declared = level.to_bytes(4, "little")
        for index, byte in enumerate(declared):
            address = LEVEL + index
            assert backing.get(address, byte) == byte
            backing[address] = byte
    return backing


def put_snapshot(lib, config, state, *, dealloc_level=None):
    """Consume the rejected open snapshot and return (projected_state, report).

    An optional independently declared level is a 4-byte runtime global. The
    report keeps the actual missing-read stop distinct from a method return.
    """
    bind(lib)
    backing = input_with_level(state, dealloc_level)
    accesses = []
    missing = []

    @opening.READ
    def rd(_context, address, target, width):
        try:
            data = opening.read(backing, address, width)
        except KeyError:
            missing.append((address, width))
            return 0
        C.memmove(target, data, width)
        accesses.append(("read", address, width, data))
        return 1

    @opening.WRITE
    def wr(_context, address, source, width):
        if any(address + i not in backing for i in range(width)):
            missing.append((address, width))
            return 0
        data = C.string_at(source, width)
        accesses.append(("write", address, width, data))
        backing.update((address + i, byte) for i, byte in enumerate(data))
        return 1

    status = lib.apfs_nx_open_put_reference(C.byref(config), rd, wr, None)
    assert status in (RETURNED, NEED_LEVEL, NEED_QUEUE), (status, missing)
    assert missing == ([(LEVEL, 4)] if status == NEED_LEVEL else [])
    vp, thread = config.vnode, config.thread

    def field(address, width):
        return opening.value(backing, address, width)

    return backing, dict(
        stop={RETURNED: "returned", NEED_LEVEL: "dealloc_level", NEED_QUEUE: "queue"}[status],
        result=0 if status == RETURNED else None,
        missing=dict(pc=LEVEL_PC, address=LEVEL, width=4) if missing else None,
        vnode=vp, usecount=field(vp + 0x60, 4), iocount=field(vp + 0x64, 4),
        writecount=field(vp + 0xb0, 4), holdcount=field(vp + 0xb4, 4),
        lock=field(vp + 0x08, 8), thread_preemption=field(thread + 0x1a8, 4),
        list_next=field(vp + 0x10, 8), list_prev=field(vp + 0x18, 8),
        queue_action="skipped" if status != NEED_QUEUE else "pending",
        writes=[(address, width, data) for op, address, width, data in accesses if op == "write"],
    )


def saved_level(live, profile, actor):
    """Import just the existing per-profile vnode deallocation policy scalar."""
    lookup = live / "apfs-nx-volume-lookup" / profile
    receipt = opening.slice_path(lookup, "released", actor, entry=True)
    frame = opening.load(receipt)
    assert frame["entry"] == LEVEL_PC
    return opening.value(opening.case_memory(frame), LEVEL, 4), receipt


def native_words(kernel):
    windows = {}
    for start, stop in PREFIX + SUFFIX:
        words = []
        for offset in range(start, stop, 4):
            word, section = kernel.word(B + offset)
            assert word and section["member"] == "com.apple.kernel", hex(B + offset)
            words.append(word)
        windows[start] = b"".join(words)
    return windows


def native_put(windows, config, state, level):
    source = input_with_level(state, level)
    vp, thread = config.vnode, config.thread
    context = opening.value(source, thread + 0x3e0)
    metadata = opening.value(source, B + 0x79d3b18)
    index = ((context >> 14) & 0xffffffff) * 16
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    data_pages = {addr & -PAGE for addr in (
        vp, thread, context, metadata + index, B + 0x79d3ac0, B + 0x79d8850, LEVEL,
    )}
    code_pages = {(B + offset) & -PAGE for offset in windows}
    for page in data_pages | code_pages:
        cpu.mem_map(page, PAGE)
    # Guest pages contain padding, but the read hook admits only captured bytes.
    for page in data_pages:
        cpu.mem_write(page, bytes(source.get(page + i, 0) for i in range(PAGE)))
    for offset, data in windows.items():
        cpu.mem_write(B + offset, data)

    reads, writes, missing = [], [], []

    def on_read(uc, _kind, address, width, _value, _):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        reads.append((pc, address, width))
        if any(address + i not in source for i in range(width)):
            missing.append((pc, address, width))
            uc.emu_stop()

    def on_write(uc, _kind, address, width, value, _):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        if any(address + i not in source for i in range(width)):
            missing.append((pc, address, width))
            uc.emu_stop()
        writes.append((address, width, value.to_bytes(width, "little")))

    def on_invalid(uc, _kind, address, width, _value, _):
        missing.append((uc.reg_read(UC_ARM64_REG_PC), address, width))
        return False

    cpu.hook_add(UC_HOOK_MEM_INVALID, on_invalid)
    cpu.hook_add(UC_HOOK_MEM_READ, on_read)
    cpu.hook_add(UC_HOOK_MEM_WRITE, on_write)
    cpu.reg_write(UC_ARM64_REG_TPIDR_EL1, thread)
    cpu.reg_write(UC_ARM64_REG_X0, vp)

    for start, stop in PREFIX + SUFFIX:
        # The omitted deferred-helper frame preserves x19 and x20.
        saved = {}
        if start == 0x807f06c:
            saved = {reg: cpu.reg_read(reg) for reg in (UC_ARM64_REG_X19, UC_ARM64_REG_X20)}
        try:
            cpu.emu_start(B + start, B + stop, count=(stop - start) // 4)
        except UcError as exc:
            locations = [(hex(pc), hex(addr), width) for pc, addr, width in missing]
            raise AssertionError((hex(B + start), locations)) from exc
        pc = cpu.reg_read(UC_ARM64_REG_PC)
        if missing:
            assert missing == [(LEVEL_PC, LEVEL, 4)] and pc == LEVEL_PC, missing
            break
        assert pc == B + stop, (hex(B + start), hex(pc), hex(B + stop))
        for reg, stored in saved.items():
            cpu.reg_write(reg, stored)

    expected = [(LEVEL_PC, LEVEL, 4)] if level is None else []
    assert missing == expected
    assert (LIST_LINK_READ, vp + 0x18, 8) in reads
    assert all(address != QUEUE_LOCK for _, address, _ in reads)
    result = None if missing else cpu.reg_read(UC_ARM64_REG_X0)
    writeback = {
        addr + i: byte
        for addr, width, _ in writes
        for i, byte in enumerate(cpu.mem_read(addr, width))
    }
    return result, writes, writeback


def check(live=LIVE, kernels=KERNELS):
    sys.path.insert(0, str(HERE.parent / "recovery"))
    from rebind_21g93 import KC

    firmware = {name: native_words(KC(path)) for name, path in kernels.items()}
    assert firmware["21G93"] == firmware["21G101"]
    reports = {}
    with TemporaryDirectory(prefix="apfs-open-put-") as tmp:
        output = Path(tmp) / "reference.so"
        subprocess.run([
            "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
            str(HERE / "apfs_nx_vnode_open_reference.c"),
            str(HERE / "apfs_nx_open_put_reference.c"), "-o", str(output),
        ], check=True)
        lib = C.CDLL(str(output))
        opening.bind(lib)
        for profile in ("vm", "8g"):
            for actor in ("target", "C"):
                config, state = opening.open_snapshot(lib, live, profile, actor, d_open_result=16)
                level, receipt = saved_level(live, profile, actor)
                assert level == 0
                reports[f"{profile}/{actor}"] = compare_case(lib, config, state, level, receipt, firmware)
    return reports


def compare_case(lib, config, state, level, receipt, firmware):
    reports = {}
    thread, vp = config.thread, config.vnode
    token = opening.value(state, thread + 0x4a0, 4)
    depth = opening.value(state, thread + 0x1a8, 4)
    for label, declared in (("retained_input", None), ("with_policy_scalar", level)):
        final, report = put_snapshot(lib, config, state, dealloc_level=declared)
        assert report["stop"] == ("dealloc_level" if declared is None else "returned")
        assert report["queue_action"] == "skipped"
        assert report["list_prev"] == opening.value(state, vp + 0x18) == 0
        assert report["list_next"] == opening.value(state, vp + 0x10) == 0
        assert report["lock"] == (token if declared is None else 0)
        assert report["thread_preemption"] == depth
        assert all(report[field] == 0 for field in ("iocount", "usecount", "writecount", "holdcount"))
        for words in firmware.values():
            result, writes, writeback = native_put(words, config, state, declared)
            assert report["result"] == result
            assert report["writes"] == writes, (report["writes"], writes)
            assert all(final[address] == byte for address, byte in writeback.items())
        report["writes"] = [dict(address=hex(addr), width=width, bytes=data.hex())
                            for addr, width, data in report["writes"]]
        reports[label] = report
    reports["policy_input"] = dict(value=level, path=str(receipt), address=hex(LEVEL), width=4)
    return reports


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", type=Path, default=LIVE)
    parser.add_argument("--json", action="store_true", help="print the full comparison")
    args = parser.parse_args()
    reports = check(args.live)
    sample = next(iter(reports.values()))
    strict = sample["retained_input"]
    completed = sample["with_policy_scalar"]
    missing = strict["missing"]
    print(f"PASS_APFS_NX_OPEN_PUT {len(reports)} rejected-open inputs on two kernels")
    print(f"retained input: {len(strict['writes'])} writes, "
          f"lock {strict['lock']:#x}, missing {missing['address']:#x}/{missing['width']} "
          f"at {missing['pc']:#x}")
    print(f"with level {sample['policy_input']['value']}: {len(completed['writes'])} writes, "
          f"lock {completed['lock']:#x}, return {completed['result']}")
    if args.json:
        print(json.dumps(reports, indent=2))
