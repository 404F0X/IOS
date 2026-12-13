"""Continue both selected boot CPU slots through memcpy and machine_set_current_thread."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

from unicorn import arm64_const as ar

from pmap_bootstrap_cpu_selection_check import (
    B,
    KC,
    MASTER,
    STACK,
    boot,
    compressed,
    cpu,
    entries,
    group,
    load,
    memory,
    phys,
    pte,
    save,
)

STOP = B + 0x814FA50
GOT = B + 0xAB2C7F0
PUBLICATION = B + 0xABC8240
REGS = {
    "tpidr_el1": ar.UC_ARM64_REG_TPIDR_EL1,
    "tpidr_el0": ar.UC_ARM64_REG_TPIDR_EL0,
    "tpidrro_el0": ar.UC_ARM64_REG_TPIDRRO_EL0,
}


def inputs(parent, declarations, own):
    base = load(parent / ("C-v1/own-input.json.gz" if own else "input.json.gz"))
    saved = load(parent / ("C-v1/joined-C.json.gz" if own else "joined-target.json.gz"))
    if own:
        state = saved["state"]
        f = state["cpu"]
        base.update(
            known_mask=f["known_mask"],
            origin=state["origin"],
            nzcv_known=f["nzcv_known"],
            q_known=f["q_known"],
            q_known_mask=state["q_known_mask"],
            initial_q=struct.pack("<64Q", *f["q"]).hex(),
        )
    else:
        f = saved["frame"]
        assert f["pc"] == entries.END
        base.update(initial_q=f["q"])
    cells = memory(saved["blocks"])
    assert f["x"][23] == cpu.CPU and f["sp"] == base["sp"]
    for d in declarations:
        address = int(d["address"], 16)
        block = bytes.fromhex(d["data"])
        assert all(address + j not in cells for j in range(len(block)))
        cells.update(enumerate(block, address))
    assert int.from_bytes(cpu.read(cells, GOT, 8), "little") == PUBLICATION
    stack = f["sp"] - 16
    assert all(a not in cells for a in range(stack, f["sp"]))
    cells.update(enumerate(b"\xcc" * 16, stack))
    base.update(
        entry=entries.END,
        registers=f["x"],
        sp=f["sp"],
        initial_nzcv=f["nzcv"] << 28,
        architecture=saved["architecture"],
        blocks=cpu.blocks(cells),
        stop_pc=STOP,
        component_scope="same arm_init stack after CpuDataEntries",
    )
    return base


def guest_stores(bank):
    def step(machine, pc, op, word, events):
        expected, name = cpu.PUBLISH[pc]
        assert op == "msr" and word == expected
        if name == "tpidr_el1":
            # No earlier instruction in this suffix consumes a thread register.
            for prior, value in bank.items():
                machine.reg_write(REGS[prior], value)
        machine.emu_start(pc, 0, count=1)
        assert machine.reg_read(ar.UC_ARM64_REG_PC) == pc + 4
        bank[name] = machine.reg_read(REGS[name])
        events.append(dict(kind="msr", pc=pc, word=word, register=name, value=bank[name]))
        assert all(machine.reg_read(REGS[n]) == v for n, v in bank.items())
        return True

    return step


def reference_action(bank):
    def action(machine, c, words, events, kind, pc, operand, output):
        if kind in (17, 18):
            event = pte.pac(machine, c, kind, pc, operand, output[0], words)
            output[0] = event["value"]
        else:
            assert kind == 29
            word, name = cpu.PUBLISH[pc]
            assert words[pc] == struct.pack("<I", word)
            bank[name] = operand
            event = dict(kind="msr", pc=pc, word=word, register=name, value=operand)
        events.append(event)
        return 1

    return action


def run(parent, out, declarations, words, decoded, lib):
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    tc, cc = [inputs(parent, declarations, own) for own in (False, True)]
    # The actors retain private frames from earlier, independent DT/PE ABIs.
    # The new 16-byte memcpy frame must be written before its first load.
    for c in (tc, cc):
        c["private_ranges"] = [
            [boot.handoff.STACK, boot.handoff.STACK + 0x8000],
            [boot.pe.STACK, boot.pe.STACK + 0x4000],
            [STACK - 0x4000, STACK],
            [c["sp"] - 16, c["sp"]],
        ]
    tp = out / "thread-target.json.gz"
    if not tp.exists():
        compressed(out / "input.json.gz", tc)
        bank = dict(tc["architecture"])
        original = group.original(tc, words, decoded, system=guest_stores(bank))
        assert original["status"] == 0 and original["stop"] == STOP, original["strict"]
        compressed(tp, dict(original, architecture=bank))
    assert load(out / "input.json.gz") == tc
    target = load(tp)
    assert target["initial_frame"] == load(parent / "joined-target.json.gz")["frame"]
    compressed(co / "own-input.json.gz", cc)
    bank = dict(cc["architecture"])
    own = phys.reference(lib, cc, words, system_action=reference_action(bank))
    own["architecture"] = bank
    compressed(co / "thread-C.json.gz", own)
    report = phys.compare_state(cc, target, own, co / "difference.json")
    assert target["architecture"] == bank
    assert own["state"]["origin"][29] == 30 and report["unknown_RAM_bytes"] == 8
    assert target["frame"]["q"][32:] == tc["initial_q"][32:]
    assert target["frame"]["sp"] == tc["sp"] and own["result"]["stop"] == STOP
    before, after = memory(cc["blocks"]), memory(own["blocks"])
    logical = int.from_bytes(cpu.read(before, MASTER, 4), "little")
    assert cpu.read(after, MASTER, 4) == struct.pack("<I", logical)
    assert cpu.read(after, cpu.CPU, 2) == struct.pack("<H", logical)
    assert cpu.read(after, entries.SLOT, 160) == cpu.read(before, entries.SLOT, 160)
    assert cpu.read(after, cpu.CPU + 0x28, 8) == struct.pack("<Q", cpu.THREAD)
    assert cpu.read(after, cpu.THREAD + 0x1A0, 12) == struct.pack("<QI", cpu.CPU, 0)
    assert cpu.read(after, PUBLICATION, 8) == struct.pack("<Q", cpu.THREAD)
    report.update(
        master_cpu=logical,
        entry=hex(entries.END),
        stop=hex(STOP),
        registers_before=cc["architecture"],
        registers_after=bank,
        actions=own["result"]["actions"],
        caller_frame_preserved=True,
        thread_bytes=0x578,
        native_boot_admission=False,
        parser_returned=False,
        registration_executed=False,
    )
    save(co / "checks.json", report)
    print(
        parent.name,
        report["status"],
        report["new_original_words"],
        report["ordered_accesses"],
        report["registers_before"],
        bank,
        hex(STOP),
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
    thread = args.q / "pmap-bootstrap-defaults/phystokv/zero/thread"
    parent = thread / "cpu-entries/linear/cpu-selection/topology-publication/stacks"
    out = parent / "thread"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    source = load(thread / "cold-windows.json")
    words, decoded = entries.bind_thread(KC(args.kernel), source)
    declarations = [
        d
        for d in source["declarations"]
        if int(d["address"], 16) in (cpu.THREAD, cpu.TEMPLATE, GOT, PUBLICATION)
    ]
    assert len(declarations) == 4
    save(
        out / "source.json",
        dict(
            build="21G93",
            declarations=declarations,
            entry=entries.END,
            stop=STOP,
            words=[[pc, w.hex(), *decoded[pc]] for pc, w in sorted(words.items())],
            public="osfmk/arm64/sptm/arm_init_sptm.c:703-713",
        ),
    )
    lib = phys.build_library(co)
    reports = {
        name: run(parent / name, out / name, declarations, words, decoded, lib)
        for name in ("ten-running6-arm-io", "p-only-running6")
    }
    save(out / "checks.json", dict(status="PASS", cases=reports))


if __name__ == "__main__":
    main()
