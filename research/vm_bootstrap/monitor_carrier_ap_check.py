"""Compare saved r3 publications/prefixes at the existing AP BootArgs consumer.

Only the new 814FEDC prefix cases execute. Inputs and access payloads stay in
memory; on-disk results contain numeric geometry and compact comparisons.
"""
from __future__ import annotations

import ctypes as C
from importlib import metadata
import json
from pathlib import Path
import subprocess
import tempfile

import arm_vm_handoff_check as ap
import monitor_carrier_layout_check as carrier

HERE = Path(__file__).resolve().parent
OUT = carrier.Q / "sptm-boot-region-transition-live/monitor-carrier-ap"
KERNEL = HERE.parents[2] / "recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
GLOBALS = {
    "virt_base": 0x7A64CA0,
    "phys_base": 0x7A93B30,
    "mem_size_input": 0x79D90F0,
    "mem_size_rounded": 0xAB9BFB0,
    "mem_size_public": 0x7A93B38,
    "mem_size_actual": 0xAB8EDF8,
    "mem_size_actual_public": 0xABA1328,
}


def save(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2) + "\n")


def layout_summary(report):
    """Whitelist geometry from the existing checks; never propagate payloads."""
    actors = {}
    for actor in ("target", "C"):
        row = report["actors"][actor]
        decoded = row["decoded"]
        actors[actor] = {
            key: row[key] for key in (
                "published_bytes", "publication_records", "copy_requested",
                "retired_store_bytes", "unique_retired_bytes",
                "source_bytes_with_successful_read_beats", "missing_source_range",
                "unwritten_r3_destination_range", "unretired_requested_destination_range",
                "copied_mem_size_actual_available", "source_mem_size_actual_available",
                "original_copy_journal_equal")
        }
        actors[actor]["layout"] = {key: decoded[key] for key in (
            "required_size", "consumed", "revision", "version", "command_offset",
            "command_capacity", "boot_flags_offset", "mem_actual_offset")}
        actors[actor]["copied_ranges"] = [[span["offset"], span["offset"] + span["bytes"]]
                                           for span in row["copied_spans"]]
    return dict(
        status="PASS_ARCHIVEABLE_CARRIER_GEOMETRY",
        source="monitor-carrier-layout/checks.json",
        m1n1_commit=report["m1n1"]["commit"],
        schema_geometry=report["m1n1"]["schema_geometry"],
        XNU_LP64_layout=report["XNU"]["compiled_actual_header_layout"],
        actors=actors,
        version_probe={key: report["version_probe"][key] for key in (
            "revision", "version", "geometry_unchanged")},
        short_last_field=report["short_last_field"],
        unknown_bytes_added=report["unknown_bytes_added"],
        historical_executions=0,
    )


def input_case(actor, kind):
    """Explicit AP function ABI, retaining exactly the selected byte authority.

    The source publication is relocated to the existing BootArgs parameter
    address. This is an independent consumer sample, not the stopped SPTM flow.
    Output globals and the private frame are new caller-owned writable storage.
    """
    if kind == "full-source":
        ranges = [(0, carrier.load_r3(actor))]
    elif kind == "retired-prefix":
        ranges = carrier.copied_spans(actor)
    else:
        raise ValueError("unknown carrier case")
    blocks = [dict(address=ap.BOOT_COPY + offset, data=raw.hex()) for offset, raw in ranges]
    blocks.append(dict(address=ap.STACK, data=bytes(0x8000).hex()))
    blocks.extend(dict(address=ap.B + address, data=bytes(8).hex()) for address in GLOBALS.values())
    case = dict(name=kind, cap=0, blocks=blocks, architecture={}, profile=1,
                unicorn_cpu_model=3, initial_q=bytes(512).hex(), initial_nzcv=0x20000000)
    case.update(ap.abi(case, ap.VM))
    return case, [[offset, offset + len(raw)] for offset, raw in ranges]


def beats(accesses):
    return [[mode, pc, address + offset, min(8, width - offset),
             data[offset * 2:(offset + min(8, width - offset)) * 2]]
            for mode, pc, address, width, data in accesses
            if not ap.STACK <= address < ap.STACK + 0x8000
            for offset in range(0, width, 8)]


def compare(lib, words, decoded, kind):
    target_input, target_ranges = input_case("target", kind)
    c_input, c_ranges = input_case("C", kind)
    assert target_ranges == c_ranges and target_input["blocks"] == c_input["blocks"]
    target = ap.oracle.raw(target_input, words, decoded)
    own = ap.reference(lib, c_input, entries=(ap.VM,))
    target_beats, c_beats = beats(target["accesses"]), beats(own["accesses"])
    assert target_beats == c_beats, (kind, "ordered nonprivate accesses differ")
    tm, cm = ap.memory(target["blocks"]), ap.memory(own["blocks"])
    assert all(value == tm[address] for address, value in cm.items()
               if not ap.STACK <= address < ap.STACK + 0x8000), (kind, "nonprivate RAM differs")
    assert (target["status"], target["stop"], target["strict"]) == (
        own["status"], own["stop"], own["strict"]), (kind, "first stop differs")
    assert not target["architecture_events"] and not own["architecture_events"]
    assert not target["pending"] and not own["calls"]
    full = kind == "full-source"
    missing = ap.B + 0x7AD54B0 if full else ap.BOOT_COPY + 0x478
    pc = ap.B + (0x814FF84 if full else 0x814FF3C)
    assert target["strict"] == [[1, pc, missing, 8]]
    expected_offsets = [8, 16, 24, 0x478] if full else [8, 16, 24]
    source_reads = [row for row in target_beats if row[0] == "r"]
    assert [row[2] - ap.BOOT_COPY for row in source_reads] == expected_offsets
    writes = [row for row in target_beats if row[0] == "w"]
    changed = {address for mode, _, address, _, _ in writes}
    outputs = {name: hex(int.from_bytes(bytes(tm[ap.B + address + j] for j in range(8)), "little"))
               for name, address in GLOBALS.items() if ap.B + address in changed}
    source = carrier.load_r3("target")
    number = lambda offset: int.from_bytes(source[offset:offset + 8], "little")
    size = ((number(24) + number(16)) & ~0x3FFF) - number(16)
    assert int(outputs["mem_size_rounded"], 16) == size
    if full:
        assert int(outputs["mem_size_actual"], 16) == number(0x478)
        assert outputs["mem_size_actual"] == outputs["mem_size_actual_public"]
        assert ap.B + 0x814FF70 in target["trace"]
    else:
        assert "mem_size_actual" not in outputs and "mem_size_actual_public" not in outputs
    return dict(
        case=kind, status="PASS_EXACT_FIRST_DEPENDENCY", input_ranges=target_ranges,
        input_actors={"original_AP": "saved target publication", "C_AP": "saved C publication"},
        original_instructions=target["instructions"], ordered_nonprivate_beats=len(target_beats),
        source_reads=[dict(pc=hex(row[1]), offset=row[2] - ap.BOOT_COPY, width=row[3])
                      for row in source_reads],
        outputs=outputs, stop_pc=hex(pc), missing_width=8,
        missing_global="SPTMArgs_pointer_7AD54B0" if full else None,
        missing_argument_offset=None if full else 0x478,
        readable_bytes_in_missing_access=0,
        post_memSizeActual_boundary_reached=full,
        post_memSizeActual_boundary=hex(ap.B + 0x814FF70),
        ordered_accesses_equal=True, nonprivate_RAM_equal=True, first_stop_equal=True,
        architecture_events=0, callee_services=0,
    )


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    old = carrier.load(carrier.OUT / "checks.json")
    assert old["status"] == "PASS_MONITOR_CARRIER_LAYOUT"
    save("layout-numbers.json", layout_summary(old))
    kernel = ap.KC(KERNEL)
    cs = ap.Cs(ap.CS_ARCH_ARM64, ap.CS_MODE_ARM)
    words, decoded = {}, {}
    # Stop at the first unavailable SPTMArgs-pointer read. No SPTMArgs or DT
    # bytes are supplied, and no instructions beyond that dependency are bound.
    for pc in range(ap.VM, ap.B + 0x814FF88, 4):
        raw = kernel.word(pc)[0]
        instruction = next(cs.disasm(raw, pc))
        words[pc] = raw
        decoded[pc] = (instruction.mnemonic, instruction.op_str)
    with tempfile.TemporaryDirectory(prefix="monitor-carrier-ap-") as temporary:
        library = Path(temporary) / "reference.so"
        build = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                "-shared", "-fPIC", str(HERE / "arm_vm_handoff.c"),
                                "-o", str(library)], capture_output=True, text=True)
        assert build.returncode == 0, "existing arm_vm_handoff.c compilation failed"
        lib = C.CDLL(str(library))
        lib.vm_arm_vm_handoff_reference.argtypes = [
            C.POINTER(ap.Bus), ap.U, C.POINTER(ap.U), ap.U, ap.U, C.c_uint,
            ap.Invoke, C.c_void_p, C.POINTER(ap.Result)]
        cases = [compare(lib, words, decoded, kind) for kind in ("full-source", "retired-prefix")]
    report = dict(
        status="PASS_MONITOR_CARRIER_AP", cases=cases,
        consumer="21G93 arm_vm_init 814FEDC; existing original CPU oracle and arm_vm_handoff.c",
        producer="Retained actual m1n1 r3 target/C source publication and SPTM retired stores",
        ABI="Independent AP function call, X0=0, X1=relocated authoritative BootArgs bytes; new private frame/output storage",
        source_domain="Explicit software caller values; source publication and short-copy negative sample are separate consumer inputs",
        version_handling="This prefix reads fixed offsets, including +478, without a revision/version read",
        unknown_argument_bytes_added=0, SPTMArgs_bytes_added=0, device_tree_bytes_added=0,
        historical_flows_reexecuted=0, new_original_cases=2, new_C_cases=2,
        dependencies={name: metadata.version(name) for name in ("unicorn", "capstone")},
        compiler="gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC; temporary library",
        rerun="python -B research/vm_bootstrap/monitor_carrier_ap_check.py",
    )
    save("checks.json", report)
    print(report["status"], [(row["case"], row["stop_pc"], row["ordered_nonprivate_beats"])
                            for row in cases])


if __name__ == "__main__":
    main()
