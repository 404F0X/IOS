"""Compose the selected boot CPU with cpu_data_init and stack publications."""

from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

import pmap_bootstrap_cpu_selection_check as selection
from pmap_bootstrap_cpu_selection_check import B, KC, boot, cpu, entries, phys, group
from pmap_bootstrap_at_check import compressed, load, memory, save, section

COLD_END = B + 0x814F818


def bind(k, parent):
    receipts = load(parent / "cold-windows.json")
    function = next(f for f in receipts["functions"] if f["name"] == "cpu_data_init_inline")
    words = {}
    decoded = {}
    for addr, raw, op, args in function["words"]:
        pc = int(addr, 16)
        words[pc] = k.word(pc)[0]
        assert words[pc].hex() == raw
        decoded[pc] = (op, args)
    return words, decoded


def initialize(k, parent, folder, out, lib):
    raw = load(folder / "raw-input.json.gz")
    copy = load(folder / "copy-target.json.gz")
    tc = dict(raw, blocks=copy["blocks"])
    literal, proof = section(k, B + 0x700E7F0, 16)
    cells = memory(tc["blocks"])
    assert all(a not in cells for a in range(B + 0x700E7F0, B + 0x700E800))
    cells.update(enumerate(literal, B + 0x700E7F0))
    before = cpu.read(cells, cpu.CPU, 0x430)
    words, decoded = bind(k, parent)
    f = copy["frame"]
    assert f["pc"] == B + 0x814F730
    arg = dict(
        tc,
        entry=f["pc"],
        registers=f["x"],
        sp=f["sp"],
        initial_q=f["q"],
        initial_nzcv=f["nzcv"] << 28,
        blocks=cpu.blocks(cells),
        stop_pc=COLD_END,
    )
    path = out / "cold-target.json.gz"
    if not path.exists():
        t = group.original(arg, words, decoded)
        compressed(path, t)
    target = load(path)
    assert target["initial_frame"] == f and target["status"] == 0
    assert target["stop"] == COLD_END and target["instructions"] == 58
    buffer = (C.c_ubyte * 0x430).from_buffer_copy(before)
    lib.cold_cpu_data.argtypes = [C.c_void_p, C.c_void_p, C.c_uint16, C.c_uint64]
    lib.cold_cpu_data.restype = None
    number = int.from_bytes(before[:2], "little")
    thread = int.from_bytes(before[0x28:0x30], "little")
    lib.cold_cpu_data(buffer, literal, number, thread)
    own = dict(cells)
    own.update(enumerate(bytes(buffer), cpu.CPU))
    observed = memory(target["blocks"])
    assert own == observed
    # Continue the same Bus at independent PE and topology function entries.
    # The topology parser remains suspended at its first registration call.
    replay = {}
    for stage in ("pe", "parse", "master"):
        prior = load(folder / (stage + "-target.json.gz"))
        if stage == "parse" and raw["cmdline"]:
            table = load(folder.parent / "argument-table.json")["block"]
            address = table["address"]
            data = bytes.fromhex(table["data"])
            assert all(a not in observed for a in range(address, address + len(data)))
            observed.update(enumerate(data, address))
        entries.apply_effects(observed, prior["accesses"])
        replay[stage] = len(prior["accesses"])
    parsed = load(folder / "C-v1/selection-C.json.gz")
    other = memory(parsed["blocks"])
    own_delta = {cpu.CPU + j for j in range(0x430)}
    private = (
        (boot.handoff.STACK, boot.handoff.STACK + 0x8000),
        (boot.pe.STACK, boot.pe.STACK + 0x4000),
        (selection.STACK - 0x4000, selection.STACK),
    )

    def public(address):
        return not any(lo <= address < hi for lo, hi in private)

    new_literal = set(range(B + 0x700E7F0, B + 0x700E800))
    assert observed.keys() - other.keys() == new_literal and other.keys() <= observed.keys()
    assert all(a in own_delta or not public(a) or observed[a] == v for a, v in other.items())
    other.update(enumerate(literal, B + 0x700E7F0))
    # The new C initializer and the previously compared C selection compose
    # by their disjoint writes, except for the selected CPU-number field.
    number_bytes = cpu.read(other, cpu.CPU, 2)
    cpu_out = bytearray(buffer)
    cpu_out[:2] = number_bytes
    other.update(enumerate(cpu_out, cpu.CPU))
    assert all(not public(a) or observed[a] == v for a, v in other.items())
    master = load(folder / "master-target.json.gz")
    assert master["frame"]["pc"] == entries.BEGIN
    f = master["frame"]
    report = load(folder / "C-v1/checks.json")
    assert f["x"][8] == report["logical"] == 0 and f["x"][23] == cpu.CPU
    return (
        f,
        observed,
        other,
        dict(
            cold_words=58,
            replayed_accesses=replay,
            literal_source=proof,
            topology_frame=load(folder / "parse-target.json.gz")["frame"],
            registration_completed=False,
            compared_public_bytes=sum(public(a) for a in other),
            private_contexts_independent=True,
        ),
    )


def stack_inputs(linear, f, cells, own, producer):
    base = load(linear / ("C-v1/own-input.json.gz" if own else "input.json.gz"))
    # Backing for the cold slot comes from its KC zero-fill declaration.
    slot, proof = section(producer["kernel"], entries.SLOT, 16)
    assert proof["zero_fill"]
    assert all(a not in cells for a in range(entries.SLOT, entries.SLOT + 16))
    cells.update(enumerate(slot, entries.SLOT))
    baseline = memory(base["blocks"])
    areas = ((cpu.CPU, 0x430), (entries.COPY_VA, 16), (entries.SLOT, 16))
    for address, size in areas:
        assert cpu.read(cells, address, size) == cpu.read(baseline, address, size)
    base.update(
        blocks=[dict(address=a, data=cpu.read(cells, a, n).hex()) for a, n in areas],
        selected_boot_cpu=producer["report"],
        intervening_untouched={"selected-master": 4},
    )
    if not own:
        base.update(registers=f["x"], sp=f["sp"], initial_q=f["q"], initial_nzcv=f["nzcv"] << 28)
    return base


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
    lib = phys.build_library(root, extra_sources=[phys.HERE.parent / "ane_sender/typed_cold.c"])
    layout = load(linear / "prefix/C-v1/checks.json")["placement"]
    for name in ("running0", "running6-mask64"):
        folder = root / name
        out = folder / "selected-stacks"
        co = out / "C-v1"
        co.mkdir(parents=True, exist_ok=True)
        f, tcells, ccells, initial = initialize(k, parent, folder, out, lib)
        producer = dict(kernel=k, report=load(folder / "C-v1/checks.json"))
        tc = stack_inputs(linear, f, tcells, False, producer)
        cc = stack_inputs(linear, f, ccells, True, producer)
        words, decoded, _ = entries.bind(k, out)
        t, g = entries.compare(out, tc, cc, words, decoded, lib, layout)
        entries.apply_effects(tcells, t["accesses"])
        entries.apply_effects(ccells, g["accesses"])
        assert all(tcells[a] == v for a, v in memory(t["blocks"]).items())
        assert all(ccells[a] == v for a, v in memory(g["blocks"]).items())
        # Preserve the enclosing contexts, including the pending topology stack.
        compressed(
            out / "joined-target.json.gz",
            dict(frame=t["frame"], blocks=cpu.blocks(tcells), producer=initial),
        )
        compressed(
            co / "joined-C.json.gz",
            dict(state=g["state"], blocks=cpu.blocks(ccells), producer=initial),
        )
        report = load(co / "checks.json")
        report.update(cold=initial, selected=producer["report"], partial_topology=True)
        save(co / "checks.json", report)
        print(name, "JOINED", hex(t["stop"]), report["cpu_pa"])


if __name__ == "__main__":
    main()
