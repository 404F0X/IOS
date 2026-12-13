"""Independent real CPU-row/processor-info/cpu_data field ABIs; no registration."""

from __future__ import annotations

import argparse
import copy
import ctypes as C
import struct
import subprocess
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from pmap_bootstrap_cpu_selection_check import (
    B,
    INFO,
    MASTER,
    KC,
    cpu,
    group,
    load,
    memory,
    save,
    compressed,
)

HERE = Path(__file__).resolve().parent
ROW, ROW_END = B + 0x86FF440, B + 0x86FF4B0
FIELDS, FIELDS_END = B + 0x815CF14, B + 0x815CF50
SCRATCH = 0x66C00800
CASES = ("ten-running6-arm-io", "p-only-running6")
U = C.c_uint64
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, C.POINTER(U))
Write = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, U)


class Bus(C.Structure):
    _fields_ = [("opaque", C.c_void_p), ("read", Read), ("write", Write)]


class Frame(C.Structure):
    _fields_ = [("x", U * 31), ("sp", U), ("q", U * 64), ("nzcv", U)]


class Result(C.Structure):
    _fields_ = [(n, U) for n in ("stop", "missing", "width", "reads", "writes")] + [
        ("status", C.c_uint)
    ]


def serialized(value):
    return {
        name: list(getattr(value, name)) if name in ("x", "q") else getattr(value, name)
        for name, _ in value._fields_
    }


def bind(kernel, out):
    words, decoded = {}, {}
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for lo, hi in ((ROW, ROW_END), (FIELDS, FIELDS_END)):
        for pc in range(lo, hi, 4):
            raw = kernel.word(pc)[0]
            op = next(cs.disasm(raw, pc))
            words[pc], decoded[pc] = raw, (op.mnemonic, op.op_str)
    save(
        out / "source.json",
        dict(
            build="21G93",
            kernel=kernel.path,
            words=[[pc, raw.hex(), *decoded[pc]] for pc, raw in sorted(words.items())],
            public=[
                "iokit/Kernel/arm/AppleARMSMP.cpp:203..223",
                "osfmk/arm64/machine_routines.c:1476..1490",
            ],
            row_component=[hex(ROW), hex(ROW_END)],
            fields_component=[hex(FIELDS), hex(FIELDS_END)],
            independent_ABIs=True,
            native_registration_executed=False,
            row_entry_arguments="X23=selected boot row byte offset; SP=separate caller scratch backing",
            fields_entry_arguments="X20=own produced processor_info; X22=own existing BootCpuData",
            external_boundaries=[
                "86FF4B0: IOPMGR callback setup, unexecuted",
                "815CF50: cluster-master bitmap setup/atomics, unexecuted",
            ],
            pending_arm_init_frame_preserved=True,
        ),
    )
    return words, decoded


def build(out):
    out.mkdir(parents=True, exist_ok=True)
    so = out / "processor-fields.so"
    cmd = [
        "gcc",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-shared",
        "-fPIC",
        str(HERE / "pmap_bootstrap_processor_fields.c"),
        "-o",
        str(so),
    ]
    done = subprocess.run(cmd, capture_output=True, text=True)
    (out / "build.log").write_text(done.stdout + done.stderr)
    assert done.returncode == 0, done.stderr
    lib = C.CDLL(str(so.resolve()))
    lib.vm_boot_processor_fields.argtypes = [C.POINTER(Bus), U, C.POINTER(Frame), C.POINTER(Result)]
    return lib


def number(cells, address, size):
    return int.from_bytes(cpu.read(cells, address, size), "little")


def fresh(base, cells, entry, stop, args):
    x = [0x100 + j for j in range(31)]
    for reg, value in args.items():
        x[reg] = value
    return dict(
        base,
        entry=entry,
        stop_pc=stop,
        registers=x,
        sp=SCRATCH,
        initial_q="a5" * 512,
        initial_nzcv=0x60000000,
        blocks=cpu.blocks(cells),
        component_scope="independent ordinary field-production ABI; original arm_init remains pending",
        independent_ABI=True,
        registration_executed=False,
        native_boot_admission=False,
        parser_returned=False,
    )


def reference(lib, arg):
    cells = memory(arg["blocks"])
    accesses, strict = [], []

    @Read
    def read(_, pc, address, size, out):
        if any(address + j not in cells for j in range(size)):
            strict.append([1, pc, address, size])
            return 0
        value = cpu.read(cells, address, size)
        out[0] = int.from_bytes(value, "little")
        accesses.append(["r", pc, address, size, value.hex()])
        return 1

    @Write
    def write(_, pc, address, size, value):
        if any(address + j not in cells for j in range(size)):
            strict.append([2, pc, address, size])
            return 0
        raw = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
        cells.update(enumerate(raw, address))
        accesses.append(["w", pc, address, size, raw.hex()])
        return 1

    frame = Frame()
    frame.x[:] = arg["registers"]
    frame.sp = arg["sp"]
    frame.q[:] = struct.unpack("<64Q", bytes.fromhex(arg["initial_q"]))
    frame.nzcv = arg["initial_nzcv"] >> 28
    result = Result()
    bus = Bus(None, read, write)
    rc = lib.vm_boot_processor_fields(C.byref(bus), arg["entry"], C.byref(frame), C.byref(result))
    return dict(
        status=rc,
        result=serialized(result),
        component_state=serialized(frame),
        strict=strict,
        architecture=copy.deepcopy(arg["architecture"]),
        architecture_events=[],
        accesses=accesses,
        blocks=cpu.blocks(cells),
    )


def byte_accesses(rows):
    return [
        [mode, pc, address + j, raw[2 * j : 2 * j + 2]]
        for mode, pc, address, size, raw in rows
        for j in range(size)
    ]


def compare(target, own, stop, inherited_difference):
    assert target["status"] == own["status"] == 0
    assert target["stop"] == own["result"]["stop"] == stop
    assert target["strict"] == own["strict"] == []
    assert target["pending"] == target["architecture_events"] == own["architecture_events"] == []
    assert byte_accesses(target["accesses"]) == byte_accesses(own["accesses"])
    tm, cm = memory(target["blocks"]), memory(own["blocks"])
    assert tm.keys() == cm.keys()
    written = {a + j for mode, pc, a, n, raw in target["accesses"] if mode == "w" for j in range(n)}
    assert not written.intersection(inherited_difference)
    assert all(tm[a] == cm[a] for a in tm if a not in inherited_difference)
    f, g = target["frame"], own["component_state"]
    assert f["x"] == g["x"] and f["sp"] == g["sp"] and f["nzcv"] == g["nzcv"]
    assert f["q"] == struct.pack("<64Q", *g["q"]).hex()
    return dict(
        original_words=target["instructions"],
        original_accesses=len(target["accesses"]),
        C_accesses=len(own["accesses"]),
        ordered_byte_accesses=len(byte_accesses(target["accesses"])),
        compared_RAM_bytes=sum(len(bytes.fromhex(b["data"])) for b in own["blocks"]),
        inherited_private_difference_bytes=len(inherited_difference),
        all_GPR_SP_Q_NZCV_equal=True,
        stop=hex(stop),
    )


def run(parent, out, lib, words, decoded):
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    snapshots = [
        load(parent / filename) for filename in ("thread-target.json.gz", "C-v1/thread-C.json.gz")
    ]
    bases = [load(parent / filename) for filename in ("input.json.gz", "C-v1/own-input.json.gz")]
    actors = [memory(s["blocks"]) for s in snapshots]
    for cells in actors:
        assert all(SCRATCH + j not in cells for j in range(0x200))
        cells.update(enumerate(b"\xa7" * 0x200, SCRATCH))
    before = [dict(cells) for cells in actors]
    assert actors[0].keys() == actors[1].keys()
    inherited_difference = {a for a in actors[0] if actors[0][a] != actors[1][a]}
    selected = []
    for cells in actors:
        first = number(cells, INFO + 0x18, 8)
        boot_row = number(cells, INFO + 0x28, 8)
        offset = boot_row - first
        assert 0 <= offset < 0x78 * 10 and offset % 0x78 == 0
        logical = number(cells, boot_row, 4)
        assert logical == number(cells, MASTER, 4) == number(cells, cpu.CPU, 2)
        selected.append(
            dict(
                row=boot_row,
                row_offset=offset,
                logical=logical,
                physical=number(cells, boot_row + 4, 4),
                cluster=number(cells, boot_row + 8, 4),
            )
        )
    stages = []
    final = None
    for label, entry, stop in (("processor-info", ROW, ROW_END), ("cpu-fields", FIELDS, FIELDS_END)):
        args = [
            ({23: s["row_offset"]} if entry == ROW else {20: SCRATCH + 0x38, 22: cpu.CPU})
            for s in selected
        ]
        inputs = [
            fresh(base, cells, entry, stop, registers)
            for base, cells, registers in zip(bases, actors, args, strict=True)
        ]
        for arg, snapshot in zip(inputs, snapshots, strict=True):
            arg["architecture"] = copy.deepcopy(snapshot["architecture"])
        compressed(out / (label + "-input.json.gz"), inputs[0])
        compressed(co / (label + "-input.json.gz"), inputs[1])
        target = group.original(inputs[0], words, decoded)
        compressed(out / (label + "-target.json.gz"), target)
        own = reference(lib, inputs[1])
        compressed(co / (label + "-C.json.gz"), own)
        stages.append(dict(label=label, **compare(target, own, stop, inherited_difference)))
        actors = [memory(target["blocks"]), memory(own["blocks"])]
        final = target, own
    assert selected[0] == selected[1]
    selection = selected[1]
    state = actors[1]
    cluster = selection["cluster"]
    expected_tpidr = (selection["logical"] & 0xFFF) | ((cluster << 12) & 0xFF000)
    assert selection["physical"] == 256
    assert (selection["logical"], cluster, expected_tpidr) == (
        (6, 1, 0x1006) if parent.name == "ten-running6-arm-io" else (0, 0, 0)
    )
    assert number(state, cpu.CPU + 0x1E0, 4) == cluster
    assert number(state, cpu.CPU + 0x428, 8) == expected_tpidr
    fields = {}
    for name, row_offset, info_offset, cpu_offset in (
        ("cluster_id", 8, 0x74, 0x1E0),
        ("l2_cache_id", 0x1C, 0x7C, 0x1E4),
        ("l2_cache_size", 0x18, 0x80, 0x1E8),
        ("l3_cache_id", 0x24, 0x84, 0x1EC),
        ("l3_cache_size", 0x20, 0x88, 0x1F0),
    ):
        value = number(state, selection["row"] + row_offset, 4)
        assert (
            value
            == number(state, SCRATCH + 0x38 + info_offset, 4)
            == number(state, cpu.CPU + cpu_offset, 4)
        )
        fields[name] = value
    for old, new, snapshot in zip(before, actors, snapshots, strict=True):
        assert cpu.read(old, MASTER, 4) == cpu.read(new, MASTER, 4)
        assert cpu.read(old, cpu.CPU, 2) == cpu.read(new, cpu.CPU, 2)
        allowed = set(range(SCRATCH, SCRATCH + 0x200))
        allowed.update(range(cpu.CPU + 0x1E0, cpu.CPU + 0x1F4))
        allowed.update(range(cpu.CPU + 0x428, cpu.CPU + 0x430))
        assert all(old[a] == new[a] for a in old if a not in allowed)
        assert snapshot["architecture"]["tpidr_el0"] == 0
    target, own = final
    # These are continuation-ready *component* frames. The original arm_init
    # frames/bank are retained separately, with their exact original type/origins.
    compressed(
        out / "joined-target.json.gz",
        dict(
            blocks=target["blocks"],
            component_frame=target["frame"],
            frame=snapshots[0]["frame"],
            architecture=snapshots[0]["architecture"],
            pending_arm_init_pc=hex(B + 0x814FA50),
            component_stop=FIELDS_END,
            registration_executed=False,
            native_boot_admission=False,
        ),
    )
    compressed(
        co / "joined-C.json.gz",
        dict(
            blocks=own["blocks"],
            component_state=own["component_state"],
            state=snapshots[1]["state"],
            architecture=snapshots[1]["architecture"],
            unknown_memory=snapshots[1]["unknown_memory"],
            pending_arm_init_pc=hex(B + 0x814FA50),
            component_stop=FIELDS_END,
            registration_executed=False,
            native_boot_admission=False,
        ),
    )
    report = dict(
        status="PASS_PROCESSOR_FIELDS_COMPONENTS",
        selected=selection,
        fields=fields,
        cpu_tpidr_el0=hex(expected_tpidr),
        stages=stages,
        original_words=sum(s["original_words"] for s in stages),
        ordered_byte_accesses=sum(s["ordered_byte_accesses"] for s in stages),
        explicit_independent_ABIs=2,
        pending_arm_init_frame_preserved=True,
        architectural_thread_registers=snapshots[1]["architecture"],
        master_and_cpu_number_preserved=True,
        registration_executed=False,
        registration_success_supplied=False,
        native_boot_admission=False,
        old_scopes_reexecuted=0,
        target_RAM_or_frame_imported_into_C=False,
    )
    save(co / "checks.json", report)
    print(
        parent.name,
        report["status"],
        fields,
        report["cpu_tpidr_el0"],
        report["original_words"],
        flush=True,
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--q", type=Path, default=Path("../.."))
    parser.add_argument(
        "--kernel",
        type=Path,
        default=Path(
            "../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
        ),
    )
    args = parser.parse_args()
    root = args.q / "pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection"
    out = root / "processor-fields"
    out.mkdir(parents=True, exist_ok=True)
    words, decoded = bind(KC(args.kernel), out)
    lib = build(out / "C-v1")
    reports = {
        name: run(root / "topology-publication/stacks/thread" / name, out / name, lib, words, decoded)
        for name in CASES
    }
    save(
        out / "checks.json",
        dict(
            status="PASS",
            cases=reports,
            original_words=sum(r["original_words"] for r in reports.values()),
            registration_executed=False,
            old_scopes_reexecuted=0,
        ),
    )


if __name__ == "__main__":
    main()
