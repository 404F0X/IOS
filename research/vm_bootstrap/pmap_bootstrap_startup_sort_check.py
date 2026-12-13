"""Run kernel_startup_bootstrap on the early trace caller's own stack."""

from __future__ import annotations

import pmap_bootstrap_timebase_check as clock
import pmap_bootstrap_startup_qsort as qsort
from pmap_bootstrap_cpu_selection_check import B, compressed, cpu, load, memory, phys, save
from pmap_bootstrap_startup_qsort import CMP, LIMIT, RETURN, SORT, TABLE

CALL, BOOTSTRAP = B + 0x814FAB0, B + 0x8730BB0
DISPATCH = B + 0x8730C94
TRACE = "timebase/ten-running6-arm-io/early-trace/software-counter"


def resume(parent, stem, own, start, end):
    prefix = parent / "C-v1" if own else parent
    c = load(prefix / ("own-input.json.gz" if own else "input.json.gz"))
    saved = load(prefix / (stem + ("-C.json.gz" if own else "-target.json.gz")))
    clock.resume(c, saved, own, start, end)
    c.pop("sample", None)
    c["component_scope"] = "kernel_startup_bootstrap from the same arm_init boot thread"
    retained = set(c["retained_verified_bytes"])
    for mode, pc, address, size, *_ in saved["accesses"]:
        if mode == "w" and any(lo <= address < hi for lo, hi in c["private_ranges"]):
            retained.update(range(address, address + size))
    c["retained_verified_bytes"] = sorted(retained)
    return c


def caller(out, lib, bound, inputs, stem):
    words, decoded, _ = bound
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    tc, cc = inputs
    path = out / (stem + "-target.json.gz")
    own_path = co / (stem + "-C.json.gz")
    if not path.exists():
        compressed(out / "input.json.gz", tc)
        target = clock.original(tc, words, decoded)
        assert target["status"] == 0 and target["stop"] == tc["stop_pc"], (
            hex(target["stop"]), target["strict"], target["pending"][:1]
        )
        compressed(path, dict(target, architecture=tc["architecture"]))
    assert load(out / "input.json.gz") == tc
    target = load(path)
    if not (co / "checks.json").exists():
        compressed(co / "own-input.json.gz", cc)
        own = phys.reference(lib, cc, words, system_action=clock.action)
        compressed(own_path, dict(own, architecture=cc["architecture"]))
        report = phys.compare_state(cc, target, own, co / "difference.json", target_input=tc)
        cpu = own["state"]["cpu"]
        x = cpu["x"]
        if stem == "call":
            assert x[:3] == [TABLE, (LIMIT - TABLE) // 24, 24]
            event = own["architecture_events"][-1]
            assert (event["operand"], event["modifier"], event["value"]) == (CMP, 0xE4FE, x[3])
            assert x[3] != CMP and x[30] == RETURN and cpu["sp"] == cc["sp"] - 0x30
            report.update(records=x[1], width=x[2], signed_comparator=hex(x[3]))
        else:
            assert x[0] == 3 and x[30] == CALL + 4 and cpu["sp"] == cc["sp"] + 0x30
            report.update(startup_phase=x[0], caller_lr=hex(x[30]))
        report.update(entry=hex(cc["entry"]), stop=hex(target["stop"]), native_boot_admission=False)
        save(co / "checks.json", report)
        print(stem, report["status"], report["new_original_words"], report["stop"])
    else:
        assert load(co / "own-input.json.gz") == cc
    return load(co / "checks.json")


def sort_input(root, parent, own):
    c = resume(parent, "call", own, SORT, RETURN)
    raw = (root / "startup-table" / ("C-v1/C.bin" if own else "target.bin")).read_bytes()
    assert len(raw) == LIMIT - TABLE
    cells = memory(c["blocks"])
    clock.add_storage(cells, dict(enumerate(raw, TABLE)))
    clock.add_stack(c, cells, c["sp"] - qsort.STACK_BYTES, c["sp"])
    c["blocks"] = cpu.blocks(cells)
    return c


def sort(root, parent, k):
    directory = next(p.parent for p in root.parents if p.name == "pmap-bootstrap-defaults")
    directory = directory / "typed-startup-cursor/map"
    out = parent / "qsort"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    words, ops = qsort.bind(k, directory, co)
    tc = sort_input(root, parent, False)
    path = out / "sort-target.json.gz"
    if not path.exists():
        compressed(out / "input.json.gz", tc)
        target = qsort.original(tc, words, ops)
        compressed(path, target)
        print("guest qsort", target["instructions"], len(target["accesses"]), hex(target["stack_low"]))
    else:
        assert load(out / "input.json.gz") == tc
        target = load(path)
    cc = sort_input(root, parent, True)
    compressed(co / "own-input.json.gz", cc)
    so = qsort.build(directory, co)
    own = qsort.reference(cc, ops, so)
    compressed(co / "sort-C.json.gz", own)
    return qsort.compare(tc, cc, target, own, co)


def main():
    root, k = clock.arguments()
    out = root / "startup-sort"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    bound = clock.bind(
        k, out,
        [(CALL, CALL + 4), (BOOTSTRAP, RETURN + 20)],
        [],
        ["osfmk/arm64/sptm/arm_init_sptm.c:719", "osfmk/kern/startup.c:245-286"],
    )
    lib = phys.build_library(co)
    inputs = [resume(root / TRACE, "trace", side, CALL, SORT) for side in (False, True)]
    caller(out, lib, bound, inputs, "call")
    sort(root, out, k)
    inputs = [resume(out / "qsort", "sort", side, RETURN, DISPATCH) for side in (False, True)]
    caller(out / "dispatch", lib, bound, inputs, "dispatch")


if __name__ == "__main__":
    main()
