"""Run only CPU6's new pmap_data_bootstrap prefix until its real IO input read."""
from __future__ import annotations

import argparse
from pathlib import Path

import pmap_bootstrap_arm_init_check as arm
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, KC, cpu, load, memory, phys, save, section

ENTRY, END = B + 0x8141BE0, B + 0x814CA8C
IO_READ, IO_POINTER, IO_COUNT = B + 0x8727330, B + 0x7AD64D0, B + 0x7AD64D8
MUTABLE_STORAGE = ((B + 0x79D88C0, 8), (B + 0xAB2F990, 12), (B + 0x7A64C80, 12))
ROOT = Path("pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection")


def number(cells, address, width=8):
    return int.from_bytes(cpu.read(cells, address, width), "little")


def bind(k, out):
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, cold = clock.bind(k, out,
        [(ENTRY, ENTRY + 4), (B + 0x814CA24, B + 0x814CA8C),
         (B + 0x814CC68, B + 0x814CDE8), (B + 0x8727314, B + 0x8727348)],
        [*MUTABLE_STORAGE, (B + 0x70AF8DC, 10), (B + 0x705B03D, 0x108)],
        ["xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap_data.c:276-385,1104-1138",
         "21G93 pmap BL 8141BE0, pmap_compute_pv_targets 814CC68, libsptm_get_io_ranges 8727314"])
    dw, dd, receipt = sequence.dispatch.dt.dt.bind(k)
    save(out / "secure-dt-source.json", receipt)
    declarations = []
    for address, size in MUTABLE_STORAGE:
        raw, source = section(k, address, size)
        declarations.append(dict(address=address, bytes=size, data=raw.hex(), source=source))
    save(out / "declarations.json", dict(
        mutable_compiler_storage=declarations,
        immutable_names=["/defaults", "pmap-pv-count", "pmap-kern-pv-count", "pmap-kern-pv-min"],
        upstream_inputs=["AB9BFB0 mem_size", "published SecureDT bytes and globals",
                         "live software PAuth bank, CPU and stack", "Args+68 inherited unchanged"],
        absent_IO_inputs=[IO_POINTER, IO_COUNT],
        forbidden_imports="no independent pmap-boot-data fixture IO, allocator output, cleared RAM or CPU state",
        native_boot_admission=False))
    return words | dw, decoded | dd, cold


def inputs(parent, cold):
    pair = arm.resume_pair(parent, ENTRY, END,
                           "same-stack CPU6 pmap_data_bootstrap DT overrides and strict IO getter")
    sequence.fill_mutable(pair, cold, MUTABLE_STORAGE)
    for c in pair:
        cells = memory(c["blocks"])
        clock.add_storage(cells, cold)
        # Storage only. The comparator admits private reads only after an
        # actual saved/current producer write; nested DT frames stay typed.
        clock.add_stack(c, cells, c["sp"] - 0x1000, c["sp"])
        c["blocks"] = cpu.blocks(cells)
        c.update(native_boot_admission=False, predecessor_reexecuted=False,
                 actual_main=False, IO_inventory_source="strict upstream same-Bus bytes")
        assert all(IO_POINTER + i not in cells for i in range(12))
    return pair


def check_data(pair, target, own, report):
    prior, cells = memory(pair[1]["blocks"]), memory(own["blocks"])
    frame = own["state"]["cpu"]
    sp = pair[1]["sp"] - 0x70
    assert frame["sp"] == sp and target["strict_before_frame"]["sp"] == sp
    assert frame["x"][29] == sp + 0x60
    assert frame["x"][30] == END
    assert frame["x"][0] == 0 and frame["x"][1] == B + 0x7A64C88
    assert frame["x"][8] == B + 0x7A64C80 and frame["x"][9] == B + 0x7AD6000
    mem_size = number(prior, B + 0xAB9BFB0)
    assert frame["x"][23] == mem_size and frame["x"][24] == mem_size >> 14
    pv_bytes = ((((mem_size >> 14) & 0xFFFFFFFF) << 3) + 0x3FFF) & 0xFFFFFC000
    assert frame["x"][25] == 0x3FFF and frame["x"][26] == pv_bytes
    assert number(cells, B + 0x79D88C0, 4) == frame["x"][22] == 0x275
    assert number(cells, B + 0x79D88C4, 4) == 0x3B00
    assert number(cells, sp + 0x60) == pair[1]["registers"][29]
    signed = number(cells, sp + 0x68)
    assert own["architecture_events"][0]["value"] == signed
    for offset, first in ((0x20, 26), (0x30, 24), (0x40, 22), (0x50, 20)):
        for j in range(2):
            assert number(cells, sp + offset + 8 * j) == pair[1]["registers"][first - j]
    returns = [e for e in own["architecture_events"] if e["pc"] == B + 0x814CD90]
    assert len(returns) == 1 and returns[0]["value"] == B + 0x814CA78
    assert target["trace"][0] == ENTRY and target["trace"][-1] == IO_READ
    assert target["trace"].count(B + 0x8700A50) == 1
    # Lookup itself queries node names through SecureDTGetProperty; identify
    # the three PV queries by their actual BL sites rather than all entries.
    for call in (0x814CCC8, 0x814CD10, 0x814CD58):
        assert target["trace"].count(B + call) == 1
    overrides = [number(cells, B + 0xAB2F990 + i * 4, 4) for i in range(3)]
    assert cpu.read(cells, B + 0xAB2F990, 12) == cpu.read(prior, B + 0xAB2F990, 12)
    assert not any(row[0] == "w" and B + 0xAB2F990 <= row[2] < B + 0xAB2F99C
                   for row in own["accesses"])
    assert cpu.read(cells, B + 0x7A64C80, 12) == cpu.read(prior, B + 0x7A64C80, 12)
    args = number(prior, B + 0x7AD54B0)
    assert number(cells, args + 0x68, 4) == 0
    assert cpu.read(cells, args, 392) == cpu.read(prior, args, 392)
    for address, size in ((B + 0x79D90E8, 8), (B + 0xAB81820, 0xA0), (B + 0xAB81948, 0x58)):
        assert cpu.read(cells, address, size) == cpu.read(prior, address, size)
    report.update(mem_size=hex(mem_size), physical_pages=frame["x"][24],
                  pv_head_allocation_bytes=pv_bytes, ptd_entries_per_page=0x275,
                  ptd_info_offset=0x3B00, pv_overrides=overrides,
                  PV_override_properties="three actual misses in the inherited /defaults node",
                  IO_pointer_input=hex(IO_POINTER), IO_count_input=hex(IO_COUNT),
                  IO_input_missing_bytes=12, Args_num_asids=0,
                  outer_signed_LR=hex(signed), PAuth_actions=len(own["architecture_events"]),
                  SecureDT_property_entries=target["trace"].count(B + 0x8700D6C),
                  same_stack=True, native_boot_admission=False,
                  actual_main=False, old_scope_words_reexecuted=0,
                  allocator_and_clear_executed=False,
                  continuation_CPU_frame="target strict_before_frame; C state.cpu")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--q", type=Path, default=Path("../.."))
    parser.add_argument("--kernel", type=Path,
        default=Path("../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"))
    args = parser.parse_args()
    root, k = args.q / ROOT, KC(args.kernel)
    parent, out = root / "pmap-entry", root / "pmap-data"
    if (out / "C-v1/checks.json").exists():
        print(load(out / "C-v1/checks.json"))
        return
    bound = bind(k, out)
    pair = inputs(parent, bound[2])
    save(out / "experiment.json", dict(
        hypothesis="the accepted CPU6 pmap frame can execute actual pmap_data_bootstrap and DT override queries before consuming its own IO producer fields",
        expected="three absent PV overrides, preserved Args+68=0, strict read 8727330 of 7AD64D0/8B",
        rejected_by="any original/C ordered access, full known RAM, typed origin, GPR, SIMD, PAuth or exact strict-frame mismatch",
        parent=str(parent), old_scope_words_reexecuted=0, native_boot_admission=False))
    co = out / "C-v1"
    co.mkdir(exist_ok=True)
    if (out / "step-target.json.gz").exists() and (co / "step-C.json.gz").exists():
        assert load(out / "input.json.gz") == pair[0]
        assert load(co / "own-input.json.gz") == pair[1]
        target, own = load(out / "step-target.json.gz"), load(co / "step-C.json.gz")
        report = phys.compare_state(pair[1], target, own, co / "difference.json", target_input=pair[0])
        report.update(entry=hex(ENTRY), stop=hex(target["stop"]), native_boot_admission=False)
    else:
        lib = phys.build_library(co, extra_sources=[sequence.HERE / "pmap_bootstrap_dt.c",
                                                    sequence.HERE / "pmap_bootstrap_startup_sequence.c"])
        target, own, report = sequence.run(out, lib, bound, pair,
                                          missing_memory=(IO_READ, IO_POINTER, 8))
    check_data(pair, target, own, report)
    sequence.finish(out, report)


if __name__ == "__main__":
    main()
