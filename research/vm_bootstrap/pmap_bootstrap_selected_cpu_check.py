"""Bind selected topology fields to the saved active per-CPU component entry."""

from __future__ import annotations

import argparse
from pathlib import Path

import pmap_bootstrap_cpu_selection_check as selection
from pmap_bootstrap_cpu_selection_check import B, KC, cpu, phys, group, topology
from pmap_bootstrap_at_check import compressed, load, memory, save
import pmap_bootstrap_at_check as ap


def source_field(folder, own):
    report = load(folder / "C-v1/checks.json")
    assert report["status"] == "PASS" and report["master"] == 0
    if own:
        result = load(folder / "C-v1/selection-C.json.gz")
    else:
        result = load(folder / "master-target.json.gz")
    cells = memory(result["blocks"])
    logical = int.from_bytes(cpu.read(cells, selection.MASTER, 4), "little")
    assert logical == int.from_bytes(cpu.read(cells, cpu.CPU, 2), "little") == report["logical"]
    assert int.from_bytes(cpu.read(cells, selection.INFO + 0x28, 8), "little") == topology.ROWS
    assert int.from_bytes(cpu.read(cells, selection.INFO + 0x18, 8), "little") == topology.ROWS
    field = cpu.read(cells, topology.ROWS + 4, 4)
    assert int.from_bytes(field, "little") == report["physical"]
    return field, dict(
        directory=str(folder),
        logical=logical,
        physical=report["physical"],
        config_correct=report["config_correct"],
        template_edit=report["template_edit"],
        pending_topology_frame=load(folder / "parse-target.json.gz")["frame"],
        registration_completed=False,
        topology_loop_completed=False,
    )


def inputs(linear, folder, own):
    # These are two explicit component entries. The topology frame remains
    # suspended before registration. The recipient retains its pmap frame.
    root = linear / "active"
    c = load(root / ("C-v1/own-input.json.gz" if own else "input.json.gz"))
    field, producer = source_field(folder, own)
    cells = memory(c["blocks"])
    assert c["entry"] == ap.TOPOLOGY and c["registers"][8] == topology.ROWS
    assert c["registers"][19] == producer["logical"] == 0
    assert int.from_bytes(cpu.read(cells, cpu.CPU + 0x2D8, 4), "little") == producer["logical"]
    before = cpu.read(cells, topology.ROWS + 4, 4)
    assert before == bytes(4)
    cells.update(enumerate(field, topology.ROWS + 4))
    c.update(
        blocks=cpu.blocks(cells),
        selected_cpu=producer,
        topology_source="explicit topology component output bound to pmap input",
        native_boot_admission=False,
    )
    return c


def bind(k, parent):
    receipt = load(parent / "source.json")
    bound = [
        row
        for row in receipt["words"]
        if ap.TOPOLOGY <= row[0] < ap.TOPOLOGY + 8 or B + 0x87274C4 <= row[0] < B + 0x87274D8
    ]
    assert len(bound) == 7
    words = {pc: k.word(pc)[0] for pc, *_ in bound}
    assert all(words[pc].hex() == raw for pc, raw, *_ in bound)
    return words, {pc: (op, args) for pc, raw, op, args in bound}


def check(linear, folder, words, decoded, lib):
    out = folder / "active-pmap"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    tp = out / (topology.NAME + "-target.json.gz")
    if not tp.exists():
        c = inputs(linear, folder, False)
        compressed(out / "input.json.gz", c)
        compressed(tp, group.original(c, words, decoded))
    target = load(tp)
    cp = co / (topology.NAME + "-C.json.gz")
    if not cp.exists():
        c = inputs(linear, folder, True)
        compressed(co / "own-input.json.gz", c)
        compressed(cp, phys.reference(lib, c, words))
    c = load(co / "own-input.json.gz")
    own = load(cp)
    row = phys.compare_state(c, target, own, co / "difference.json")
    final = own["state"]["cpu"]
    producer = c["selected_cpu"]
    assert target["instructions"] == 7 and target["stop"] == topology.NEXT
    assert final["x"][0] == producer["physical"]
    assert final["x"][16] == 0x13 and final["x"][30] == B + 0x814ED40
    assert final["sp"] == c["sp"] and own["result"]["returned"] == 0
    assert own["accesses"] == [
        ["r", ap.TOPOLOGY, topology.ROWS + 4, 4, producer["physical"].to_bytes(4, "little").hex(), 0]
    ]
    row.update(
        logical=producer["logical"],
        physical=producer["physical"],
        config_correct=producer["config_correct"],
        stop=hex(topology.NEXT),
        registration_completed=False,
        topology_loop_completed=False,
        component_input_binding=True,
        native_boot_admission=False,
    )
    save(co / "checks.json", row)
    print(folder.name, row["status"], row["logical"], row["physical"], row["stop"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--q", type=Path, default=Path("../.."))
    p.add_argument(
        "--kernel",
        type=Path,
        default=Path(
            "../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
        ),
    )
    args = p.parse_args()
    parent = args.q / "pmap-bootstrap-defaults/phystokv/zero/thread"
    linear = parent / "cpu-entries/linear"
    root = linear / "cpu-selection"
    k = KC(args.kernel)
    words, decoded = bind(k, parent)
    lib = phys.build_library(root)
    for name, running, mask in selection.CASES:
        if running is not None:
            check(linear, root / name, words, decoded, lib)


if __name__ == "__main__":
    main()
