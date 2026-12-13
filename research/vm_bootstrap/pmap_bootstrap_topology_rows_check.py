"""Independent ordinary CPU-row ABIs and KC cluster-offset tail; no SPTM return."""

from __future__ import annotations

import argparse
import ctypes as C
import struct
import subprocess
from pathlib import Path

import pmap_bootstrap_cpu_selection_check as selection
from pmap_bootstrap_cpu_selection_check import B, KC, cpu, group, load, memory, save, compressed

HERE = Path(__file__).resolve().parent
SP = selection.STACK - 0x120
FP = SP + 0x110
OFFSETS = B + 0x7A65430
INIT, INIT_END = B + 0x815B854, B + 0x815B888
ROW, TAIL, END = B + 0x815B894, B + 0x815C208, B + 0x815C240
CASES = (
    ("ten-running0", "running0", selection.FULL, 10, 0),
    ("ten-running6", "running6-mask64", selection.FULL, 10, 6),
    ("p-only-running6", "running6-mask64", 0x3C0, 4, 0),
)


class Cursor(C.Structure):
    _fields_ = [
        ("cursor", C.c_uint64),
        ("mask", C.c_uint64),
        ("physical_to_logical", C.c_int64 * 2),
        ("maximum_aff0", C.c_int64 * 2),
        ("children", C.c_uint32),
        ("visited", C.c_uint32),
        ("initialized", C.c_uint32),
        ("done", C.c_uint32),
    ]


def cursor_json(state):
    return {
        name: list(getattr(state, name))
        if name in ("physical_to_logical", "maximum_aff0")
        else getattr(state, name)
        for name, _ in Cursor._fields_
    }


def build(out, extra_sources=()):
    out.mkdir(parents=True, exist_ok=True)
    so = out / "topology-rows.so"
    command = [
        "gcc",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-shared",
        "-fPIC",
        str(HERE / "pmap_bootstrap_cpu_selection.c"),
        *map(str, extra_sources),
        "-o",
        str(so),
    ]
    done = subprocess.run(command, capture_output=True, text=True)
    (out / "build.log").write_text(done.stdout + done.stderr)
    assert done.returncode == 0, done.stderr
    lib = C.CDLL(str(so.resolve()))
    lib.vm_boot_topology_rows_begin.restype = None
    lib.vm_boot_topology_rows_begin.argtypes = [C.POINTER(Cursor), C.c_uint64, C.c_void_p]
    lib.vm_boot_topology_rows_next.argtypes = (
        [C.c_void_p, C.c_size_t] + [C.c_void_p] * 4 + [C.POINTER(Cursor)]
    )
    lib.vm_boot_topology_rows_offsets.argtypes = [C.POINTER(Cursor), C.c_void_p]
    lib.vm_boot_topology_rows_offsets.restype = C.c_uint
    lib.vm_boot_cpu_rows.argtypes = (
        [C.c_void_p, C.c_size_t] + [C.c_void_p] * 3 + [C.c_uint, C.c_uint64, C.c_void_p]
    )
    return lib


def put(cells, address, data):
    cells.update(enumerate(data, address))


def input_cells(blocks, cpus, mask):
    cells = memory(blocks)
    put(cells, SP + 0x30, struct.pack("<Q", mask))
    put(cells, SP + 0x3C, struct.pack("<I", 10))
    put(cells, SP + 0x40, struct.pack("<5Q", cpus, cpus, 0, 0, 0))
    return cells


def abi(raw, cells, entry, stop):
    x = [0x100 + i for i in range(30)] + [0x7FFF8E00]
    x[29] = FP
    return dict(
        raw,
        blocks=cpu.blocks(cells),
        registers=x,
        entry=entry,
        stop_pc=stop,
        sp=SP,
        initial_q="a5" * 512,
        initial_nzcv=0,
        architecture={},
        component_scope="independent ordinary row/offset ABI; pending registrations are external",
        parser_returned=False,
        registration_executed=False,
    )


def original(raw, cells, entry, stop, out, label, words, decoded):
    arg = abi(raw, cells, entry, stop)
    source, target = out / (label + "-input.json.gz"), out / (label + "-target.json.gz")
    if target.exists():
        assert load(source) == arg
        result = load(target)
    else:
        compressed(source, arg)
        result = group.original(arg, words, decoded, limit=80000)
        compressed(target, result)
    assert result["status"] == 0 and result["stop"] == stop, (
        label,
        hex(result["stop"]),
        result["strict"],
        result["pending"][:1],
    )
    assert all(pc != selection.REGISTER for pc in result["trace"]), (
        "registration must remain outside every ABI"
    )
    return memory(result["blocks"]), result


def compare_public(target, own):
    private = (
        (selection.boot.handoff.STACK, selection.boot.handoff.STACK + 0x8000),
        (selection.boot.pe.STACK, selection.boot.pe.STACK + 0x4000),
        (selection.STACK - 0x4000, selection.STACK),
    )
    assert target.keys() == own.keys()
    differences = [
        hex(a) for a in target if target[a] != own[a] and not any(lo <= a < hi for lo, hi in private)
    ]
    assert not differences, differences[:12]
    return sum(not any(lo <= a < hi for lo, hi in private) for a in target)


def run_case(parent, out, name, source, mask, expected_count, boot_logical, lib, words, decoded):
    case = out / name
    co = case / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    raw = load(parent / source / "raw-input.json.gz")
    target_pe = load(parent / source / "pe-target.json.gz")
    own_pe = load(parent / source / "C-v1/pe-C.json.gz")
    cpus = raw["tree_address"] + 4028
    tc = input_cells(target_pe["blocks"], cpus, mask)
    cc = input_cells(own_pe["blocks"], cpus, mask)
    cold = {a: cpu.read(cc, a, n) for _, a, n in selection.REGIONS}
    initial_flag = cc[selection.CORRECT]
    arrays = [(C.c_ubyte * n).from_buffer_copy(cold[a]) for _, a, n in selection.REGIONS]
    tree = cpu.read(cc, cpus, raw["tree_size"] - 4028)
    tree_buffer = C.create_string_buffer(tree)
    flag = C.c_ubyte(initial_flag)
    state, offsets = Cursor(), (C.c_ubyte * 16)()
    compressed(co / "own-input.json.gz", dict(raw, blocks=cpu.blocks(cc), explicit_row_mask=mask))
    lib.vm_boot_topology_rows_begin(C.byref(state), mask, offsets)
    put(cc, OFFSETS, bytes(offsets))
    tc, init = original(raw, tc, INIT, INIT_END, case, "initialization", words, decoded)
    compared_bytes = compare_public(tc, cc)
    original_words = init["instructions"]
    ordered_accesses = len(init["accesses"])
    stages = []
    index = 0
    while True:
        count_before = int.from_bytes(bytes(arrays[2])[4:8], "little")
        rc = lib.vm_boot_topology_rows_next(
            tree_buffer, len(tree), *arrays, C.byref(flag), C.byref(state)
        )
        assert rc in (0, 1), (name, index, rc)
        label = f"row-{index:02d}" if rc else "exhaustion"
        tc, guest = original(
            raw, tc, ROW, selection.REGISTER if rc else TAIL, case, label, words, decoded
        )
        for (_, address, _), data in zip(selection.REGIONS, arrays, strict=True):
            put(cc, address, bytes(data))
        cc[selection.CORRECT] = flag.value
        compared_bytes = compare_public(tc, cc)
        actual_map = struct.unpack("<2q", cpu.read(tc, FP - 0x70, 16))
        actual_max = struct.unpack("<2q", cpu.read(tc, FP - 0x80, 16))
        assert actual_map == tuple(state.physical_to_logical)
        assert actual_max == tuple(state.maximum_aff0)
        assert int.from_bytes(cpu.read(tc, SP + 0x30, 8), "little") == state.mask
        assert int.from_bytes(cpu.read(tc, SP + 0x60, 8), "little") == state.visited
        if rc:
            physical = int.from_bytes(
                bytes(arrays[0])[count_before * 0x78 + 4 : count_before * 0x78 + 8], "little"
            )
            assert guest["frame"]["x"][0] == physical
        summary = dict(
            label=label,
            words=guest["instructions"],
            accesses=len(guest["accesses"]),
            cursor=cursor_json(state),
            next_registration_pending=bool(rc),
        )
        compressed(co / (label + "-C.json.gz"), dict(blocks=cpu.blocks(cc), **summary))
        stages.append(summary)
        original_words += guest["instructions"]
        ordered_accesses += len(guest["accesses"])
        if not rc:
            break
        index += 1
    slots = lib.vm_boot_topology_rows_offsets(C.byref(state), offsets)
    put(cc, OFFSETS, bytes(offsets))
    tc, tail = original(raw, tc, TAIL, END, case, "offsets", words, decoded)
    compared_bytes = compare_public(tc, cc)
    original_words += tail["instructions"]
    ordered_accesses += len(tail["accesses"])
    written_offsets = [(a, n) for mode, pc, a, n, value in tail["accesses"] if mode == "w"]
    assert written_offsets == [
        (OFFSETS + 8 * i, 8) for i in range(2) if state.physical_to_logical[i] != -1
    ]
    info = bytes(arrays[2])
    count = struct.unpack_from("<I", info, 4)[0]
    boot_cpu, boot_cluster = struct.unpack_from("<QQ", info, 0x28)
    assert count == expected_count == index
    assert boot_cpu == selection.ROWS + 0x78 * boot_logical
    actual_offsets = struct.unpack("<2q", bytes(offsets))
    expected_offsets = (0, 6) if expected_count == 10 else (-1, 0)
    assert actual_offsets == expected_offsets
    assert tuple(state.maximum_aff0) == ((5, 3) if expected_count == 10 else (0, 3))
    clusters = [
        struct.unpack_from("<4IQ", bytes(arrays[1]), i * 0x48)
        for i in range(struct.unpack_from("<I", info, 0xC)[0])
    ]
    assert clusters == (
        [(0, 1, 6, 0, 0x3F), (1, 2, 4, 6, 0x3C0)] if count == 10 else [(0, 2, 4, 0, 0xF)]
    )
    # Exercise the retained API on the new multi-row inputs, without rerunning any saved scope.
    legacy = [(C.c_ubyte * n).from_buffer_copy(cold[a]) for _, a, n in selection.REGIONS]
    legacy_flag = C.c_ubyte(initial_flag)
    assert (
        lib.vm_boot_cpu_rows(tree_buffer, len(tree), *legacy, 10, mask, C.byref(legacy_flag)) == count
    )
    assert [bytes(a) for a in legacy] == [bytes(a) for a in arrays] and legacy_flag.value == flag.value
    report = dict(
        status="PASS_ORDINARY_TOPOLOGY_ROWS",
        cpu_count=count,
        clusters=clusters,
        physical_to_logical=list(state.physical_to_logical),
        maximum_aff0=list(state.maximum_aff0),
        cluster_offsets=list(actual_offsets),
        affine_slots=slots,
        boot_logical=boot_logical,
        boot_cpu=hex(boot_cpu),
        boot_cluster=hex(boot_cluster),
        config_correct=flag.value,
        original_words=original_words,
        ordered_accesses=ordered_accesses,
        compared_public_ram_bytes=compared_bytes,
        stages=stages,
        explicit_ordinary_component_ABIs=True,
        registration_calls_executed=0,
        registration_returns_supplied=0,
        parser_returned=False,
        system_register_tail_pending=True,
        old_scopes_reexecuted=0,
        target_state_imported_into_C=False,
        retained_api_equal=True,
        parent_original=str(parent / source / "pe-target.json.gz"),
        parent_C=str(parent / source / "C-v1/pe-C.json.gz"),
        explicit_row_mask=mask,
    )
    compressed(
        co / "offsets-C.json.gz", dict(blocks=cpu.blocks(cc), cursor=cursor_json(state), report=report)
    )
    save(co / "checks.json", report)
    print(name, report["status"], count, actual_offsets, original_words, flush=True)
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
    parent = args.q / "pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection"
    out = parent / "topology-rows"
    out.mkdir(parents=True, exist_ok=True)
    words, decoded = selection.bind(KC(args.kernel), out)
    lib = build(out / "C-v1")
    reports = [run_case(parent, out, *case, lib, words, decoded) for case in CASES]
    save(
        out / "checks.json",
        dict(
            status="PASS",
            cases=len(reports),
            original_words=sum(r["original_words"] for r in reports),
            ordered_accesses=sum(r["ordered_accesses"] for r in reports),
            registration_calls_executed=0,
            registration_returns_supplied=0,
            parser_returned=False,
        ),
    )


if __name__ == "__main__":
    main()
