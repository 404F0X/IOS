"""Isolated DT configuration and checked-copy calls after second DT return."""
from __future__ import annotations

import argparse
from pathlib import Path

import sptm_io_lock_regs_lookup_check as lookup
from sptm_io_source_ranges_check import inherited_input
from vnode_reference_check import compressed, load, save

stacks, f = lookup.stacks, lookup.f
ROOT = lookup.source.OUT.parent
COPY, COPY_RETURN = 0x6DC30, 0x78B58
LOCK = "/device-tree/chosen/lock-regs"


def input_state(case, prior, actor, size):
    saved = load(prior / ("target.json.gz" if actor == "original" else "C-v1/C.json.gz"))
    frame = saved["frame"] if actor == "original" else saved["final_state"]
    current = saved if actor == "original" else saved["result"]
    base = f.base(case)
    assert current["stop"] == base + 0x896AC and not current["status"]
    receipt = inherited_input(case, saved)
    subtree = receipt["static_subtrees"][LOCK]
    assert subtree["bytes"] == 572
    address = receipt["tree"] + subtree["offset"]
    entry = base + (COPY if size else lookup.START)
    saved["call_input"] = dict(prior_pc=current["stop"], entry=entry, subtree=address,
                               bytes=size, function_ABI=True, actual_main=False)
    current["stop"] = entry
    if actor == "original":
        frame["pc"] = entry
    if size:
        # Scratch below SP belongs to this isolated copy call. No register
        # configuration, memory-mapped device or device tree entry is written.
        scratch = frame["sp"] - 0x180
        frame["x"][:4] = [scratch, address, size, 128]
        frame["x"][30] = base + COPY_RETURN
        if actor == "C":
            frame["known_mask"] |= 15 | (1 << 30)
        saved["call_input"].update(destination=scratch, capacity=128,
                                   declared_return=base + COPY_RETURN)
    return saved


def read_bytes(case, state, address, size):
    reader = stacks.init.cpu.backing(case, state)
    try:
        assert (address & 0x3FFF) + size <= 0x4000
        root = state["software_cpu_bank_after"]["ttbr1_el1"]
        pa, _ = f.mmu.tables.walk(reader, root, address)
        return reader.read(pa, size)
    finally:
        reader.close()


def compare(case, prior, out, lib, size):
    start = COPY if size else lookup.START
    end = COPY_RETURN if size else lookup.DIAGNOSTIC
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    initial = input_state(case, prior, "original", size)
    other = input_state(case, prior, "C", size)
    assert initial["call_input"] == other["call_input"]
    for folder, state in ((out, initial), (co, other)):
        path = folder / "input-state.json.gz"
        if not path.exists():
            compressed(path, state)
        assert load(path) == state
    tp, cp = out / "target.json.gz", co / "C.json.gz"
    if not tp.exists():
        target = stacks.original(case, initial, start, end)
        if not size:
            target.update(status=4, strict=[[4, target["stop"], target["stop"], 0]])
        compressed(tp, target)
    if not cp.exists():
        service = lib.vm_sptm_dt_copy_reference if size else lib.vm_sptm_dt_config_reference
        own = lookup.service_reference(case, other, start, service)
        if own["errors"] or own["result"]["stop"] != f.base(case) + end:
            compressed(co / "incomplete.json.gz", own)
            raise AssertionError((own["errors"], own["result"]))
        compressed(cp, own)
    target, own = load(tp), load(cp)
    report = stacks.init.cpu.compare_state(target, own)
    args = initial["call_input"]
    if size:
        assert own["result"]["returned"] and own["result"]["value"] == args["destination"]
        for before, after in ((initial, target), (other, own)):
            expected = read_bytes(case, before, args["subtree"], size)
            assert read_bytes(case, after, args["destination"], size) == expected
            for mode, _, address, width, _ in after["accesses"]:
                if mode == "w":
                    assert args["destination"] <= address <= args["destination"] + size - width
    else:
        assert own["result"]["pending"]["pc"] == f.base(case) + 0x78C14
        assert target["frame"]["x"][21] == f.base(case) + 0x7B53
        assert target["fetches"][-1]["pc"] == own["result"]["pending"]["pc"]
        report["missing_property"] = "aperture-count"
    report.update(status="PASS", input=args, actual_main=False, SIMD_exported=False)
    save(co / "checks.json", report)
    print(out.name, report["instructions"], report["accesses"], report["architecture_events"])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior", type=Path, default=ROOT / "lock-regs-io/cpu/dt")
    parser.add_argument("--output", type=Path, default=ROOT / "dt-config-services")
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    case = load(args.prior / "input.json.gz")
    case.update(actual_same_main=False, context_scope="second DT isolated config and copy")
    case["helper_ranges"].extend([[lookup.START, 0x78CE4], [0x6DC30, 0x6DC4C],
                                  [0x6BB30, 0x6BC18], [0x6BCD0, 0x6BD04]])
    path = out / "input.json.gz"
    if not path.exists():
        compressed(path, case)
    assert load(path) == case
    lib = lookup.build_services(out)
    reports = [compare(case, args.prior, out / name, lib, size)
               for name, size in (("short", 8), ("vector", 128), ("config", 0))]
    save(out / "checks.json", dict(status="PASS_DT_CONFIG_SERVICES", reports=reports,
                                   actual_main=False, native_boot_admission=False))


if __name__ == "__main__":
    main()
