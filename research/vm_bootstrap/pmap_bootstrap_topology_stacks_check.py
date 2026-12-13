"""Run the uninterrupted arm_init master-CPU and stack publication component."""

from __future__ import annotations

import argparse
from pathlib import Path

from pmap_bootstrap_cpu_selection_check import (
    INFO,
    KC,
    MASTER,
    ROWS,
    compressed,
    cpu,
    entries,
    load,
    memory,
    phys,
    save,
)


def inputs(linear, parent, slots, own):
    # Both actors retain their own cold CPU bytes, linear BootArgs pair and
    # completed topology records. No incoming register identifies the CPU.
    base = load(linear / ("C-v1/own-input.json.gz" if own else "input.json.gz"))
    cold = memory(base["blocks"])
    source = parent / ("C-v1/publish-C.json.gz" if own else "publish-target.json.gz")
    published = load(source)
    cells = memory(published["blocks"])
    assert cpu.read(cells, entries.COPY_VA, 16) == cpu.read(cold, entries.COPY_VA, 16)
    assert cpu.read(cold, entries.SLOT, 16) == slots[:16]
    assert all(entries.SLOT + i not in cells for i in range(len(slots)))
    cells.update(enumerate(slots, entries.SLOT))
    cells.update(enumerate(cpu.read(cold, cpu.CPU, 0x430), cpu.CPU))
    if own:
        bank = {k: published["publication"][k] for k in ("tpidr_el0", "tpidrro_el0")}
        base.update(registers=[0] * 31, known_mask=0, origin=list(range(1, 32)))
    else:
        bank = {
            e["register"]: e["value"] for e in published["architecture_events"] if e["kind"] == "msr"
        }
        base.update(registers=list(range(0x100, 0x11E)) + [0x7FFF8E00])
    regions = [
        (INFO + 0x28, 8),
        (ROWS, 10 * 0x78),
        (MASTER, 4),
        (cpu.CPU, 0x430),
        (entries.COPY_VA, 16),
        (entries.SLOT, len(slots)),
    ]
    base.update(
        entry=entries.SELECT,
        blocks=[dict(address=a, data=cpu.read(cells, a, n).hex()) for a, n in regions],
        architecture=bank,
        topology_source=str(source),
        parser_returned=False,
        registration_executed=False,
        component_scope="independent arm_init after topology",
    )
    return base, cells


def run(linear, parent, out, bound, lib, layout, expected):
    co = out / "C-v1"
    if (co / "joined-C.json.gz").exists():
        return load(co / "checks.json")
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, slots = bound
    tc, original_cells = inputs(linear, parent, slots, False)
    cc, own_cells = inputs(linear, parent, slots, True)
    target, own = entries.compare(out, tc, cc, words, decoded, lib, layout)
    report = load(co / "checks.json")
    assert report["master_cpu"] == expected == (cc["architecture"]["tpidr_el0"] & 0xFFF)
    assert tc["architecture"] == cc["architecture"]
    assert int.from_bytes(cpu.read(own_cells, ROWS + expected * 0x78 + 4, 4), "little") == 0x100
    for cells, result in [(original_cells, target), (own_cells, own)]:
        entries.apply_effects(cells, result["accesses"])
        assert all(cells[a] == value for a, value in memory(result["blocks"]).items())
    compressed(
        out / "joined-target.json.gz",
        dict(
            blocks=cpu.blocks(original_cells), frame=target["frame"], architecture=tc["architecture"]
        ),
    )
    compressed(
        co / "joined-C.json.gz",
        dict(blocks=cpu.blocks(own_cells), state=own["state"], architecture=cc["architecture"]),
    )
    print(parent.name, "master_cpu", report["master_cpu"], "slot", report["slot"])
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
    linear = args.q / "pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear"
    parent = linear / "cpu-selection/topology-publication"
    out = parent / "stacks"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    bound = entries.bind(KC(args.kernel), out, include_selection=True)
    lib = phys.build_library(co)
    layout = load(linear / "prefix/C-v1/checks.json")["placement"]
    reports = {
        name: run(linear, parent / name, out / name, bound, lib, layout, expected)
        for name, expected in [("ten-running6-arm-io", 6), ("p-only-running6", 0)]
    }
    save(out / "checks.json", dict(status="PASS", cases=reports, parser_returned=False))


if __name__ == "__main__":
    main()
