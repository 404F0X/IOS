"""Consume independently registered CPU fields in the real current-thread leaf."""

from __future__ import annotations

import pmap_bootstrap_timebase_check as clock
import pmap_bootstrap_topology_thread_check as thread
from pmap_bootstrap_cpu_selection_check import B, compressed, cpu, group, load, memory, phys, save

ENTRY = B + 0x7FC5A44
END = B + 0x7FC5A64


def inputs(root, folder, own):
    # Take the CPU record and retained arm_init frame from the same actor.
    # X0 and LR are live across the preemption store after the previous call.
    c = load(
        root / clock.THREAD_PATH / folder.name / ("C-v1/own-input.json.gz" if own else "input.json.gz")
    )
    saved = load(folder / ("C-v1/joined-C.json.gz" if own else "joined-target.json.gz"))
    frame = saved["state"]["cpu"] if own else saved["frame"]
    assert frame["x"][0] == cpu.THREAD and frame["x"][30] == B + 0x814FA4C
    clock.resume(c, saved, own, clock.ENTRY, frame["x"][30])
    c.update(
        entry=ENTRY,
        component_scope="independent call on published processor fields",
        arm_init_resume=clock.ENTRY,
        registration_executed=False,
    )
    return c


def run(root, folder, lib, words, decoded):
    out = folder / "current-thread"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    tc, cc = [inputs(root, folder, side) for side in (False, True)]
    tp = out / "target.json.gz"
    if not tp.exists():
        compressed(out / "input.json.gz", tc)
        bank = tc["architecture"].copy()
        guest = group.original(tc, words, decoded, system=thread.guest_stores(bank))
        assert guest["status"] == 0 and guest["stop"] == tc["stop_pc"]
        compressed(tp, dict(guest, architecture=bank))
    assert load(out / "input.json.gz") == tc
    target = load(tp)
    compressed(co / "own-input.json.gz", cc)
    bank = cc["architecture"].copy()
    own = phys.reference(lib, cc, words, system_action=thread.reference_action(bank))
    compressed(co / "C.json.gz", dict(own, architecture=bank))
    report = phys.compare_state(cc, target, own, co / "difference.json")
    assert target["architecture"] == bank and bank["tpidr_el1"] == cpu.THREAD
    source = memory(cc["blocks"])
    cached = int.from_bytes(cpu.read(source, cpu.CPU + 0x428, 8), "little")
    assert bank["tpidr_el0"] == cached == (0x1006 if folder.name == "ten-running6-arm-io" else 0)
    assert bank["tpidrro_el0"] == int.from_bytes(cpu.read(source, cpu.THREAD + 0x130, 8), "little")
    assert target["instructions"] == 8 and len(own["architecture_events"]) == 3
    assert memory(own["blocks"]) == source
    report.update(
        before=cc["architecture"],
        after=bank,
        cached=cached,
        msrs=3,
        stop=hex(target["stop"]),
        independent_leaf_call=True,
        scheduler_ran=False,
        registration_executed=False,
    )
    save(co / "checks.json", report)
    print(folder.name, report["status"], report["ordered_accesses"], hex(cached))
    return report


def main():
    root, k = clock.arguments()
    parent = root / "processor-fields"
    out = parent / "current-thread"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    words, decoded, _ = clock.bind(
        k, out, [(ENTRY, END)], [], ["osfmk/arm64/machine_routines.c:1487-1490"]
    )
    lib = phys.build_library(co)
    reports = {name: run(root, parent / name, lib, words, decoded) for name, _ in clock.CASES}
    save(out / "checks.json", dict(status="PASS", cases=reports))


if __name__ == "__main__":
    main()
