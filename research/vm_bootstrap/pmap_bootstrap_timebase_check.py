"""Run the PE timebase callback from the two selected arm_init thread checkpoints."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

from pmap_bootstrap_cpu_selection_check import (
    B,
    KC,
    boot,
    compressed,
    cpu,
    group,
    load,
    memory,
    phys,
    pte,
    save,
    section,
)

DENOMINATOR = B + 0x814F96C
ENTRY, RETURN = B + 0x814FA50, B + 0x814FA7C
CALLBACK, INVALID = B + 0x816253C, B + 0x81625E0
CLOCK, RTC, POINTER = B + 0xABA45A0, B + 0xAB28000, B + 0xABF84B8
THREAD_PATH = "topology-publication/stacks/thread"
CASES = (("ten-running6-arm-io", ""), ("p-only-running6", "compact"))


def arguments():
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
    return parent, KC(args.kernel)


def bind(k, out, spans, storage, public):
    cs = boot.dt.Cs(boot.dt.CS_ARCH_ARM64, boot.dt.CS_MODE_ARM)
    words, decoded, cold = {}, {}, {}
    for start, end in spans:
        for pc in range(start, end, 4):
            raw = k.word(pc)[0]
            op = next(cs.disasm(raw, pc))
            words[pc], decoded[pc] = raw, (op.mnemonic, op.op_str)
    declarations = []
    for address, size in storage:
        data, source = section(k, address, size)
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, data=data.hex(), source=source))
    save(
        out / "source.json",
        dict(
            build="21G93",
            public=public,
            declarations=declarations,
            words=[[pc, value.hex(), *decoded[pc]] for pc, value in sorted(words.items())],
        ),
    )
    return words, decoded, cold


def resume(c, saved, own, start, end):
    if "pending_arm_init_pc" in saved:
        assert int(saved["pending_arm_init_pc"], 16) == start
    else:
        assert (saved["result"]["stop"] if own else saved["stop"]) == start
    if own:
        state = saved["state"]
        frame = state["cpu"]
        c.update(
            known_mask=frame["known_mask"],
            nzcv_known=frame["nzcv_known"],
            q_known=frame["q_known"],
            q_known_mask=state["q_known_mask"],
            origin=state["origin"].copy(),
            unknown_memory=saved["unknown_memory"],
            initial_q=struct.pack("<64Q", *frame["q"]).hex(),
        )
    else:
        frame = saved["frame"]
        assert frame["pc"] == start
        c.update(initial_q=frame["q"])
    c.update(
        entry=start,
        stop_pc=end,
        registers=frame["x"].copy(),
        sp=frame["sp"],
        initial_nzcv=frame["nzcv"] << 28,
        blocks=saved["blocks"],
        architecture=saved["architecture"].copy(),
    )
    return c


def add_storage(cells, cold):
    for address, value in cold.items():
        assert cells.setdefault(address, value) == value, hex(address)


def add_stack(c, cells, lo, hi):
    # Only storage is added. The comparator rejects private reads that
    # have no corresponding producer write in the saved or current frame.
    for address in range(lo, hi):
        cells.setdefault(address, 0xCC)
    c["private_ranges"].append([lo, hi])


def produce_denominator(parent, out, lib, words, decoded):
    # 814F96C is the last definition of W22 before the topology call. Use
    # only this callee-saved output, independently on each side.
    raw = load(parent / "topology-rows/ten-running6/offsets-input.json.gz")
    c = dict(
        raw,
        blocks=[],
        entry=DENOMINATOR,
        stop_pc=DENOMINATOR + 4,
        private_ranges=[],
        retained_verified_bytes=[],
        unknown_memory=[],
        known_mask=0,
        origin=list(range(1, 32)),
        q_known=False,
        q_known_mask=0,
        nzcv_known=False,
        component_scope="MOV W22, #1",
    )
    original = group.original(c, words, decoded)
    own = phys.reference(lib, c, words)
    assert (
        original["instructions"] == 1 and original["stop"] == own["result"]["stop"] == DENOMINATOR + 4
    )
    assert own["state"]["cpu"]["known_mask"] == 1 << 22
    value = original["frame"]["x"][22], own["state"]["cpu"]["x"][22]
    assert value == (1, 1)
    compressed(out / "denominator.json.gz", dict(input=c, target=original, reference=own))
    return value


def inputs(parent, clock, own, denominator, cold, stop):
    c = load(parent / ("C-v1/own-input.json.gz" if own else "input.json.gz"))
    saved = load(parent / ("C-v1/thread-C.json.gz" if own else "thread-target.json.gz"))
    resume(c, saved, own, ENTRY, stop)
    cells = memory(c["blocks"])
    pe = clock / ("C-v1/C.json.gz" if own else "target.json.gz")
    producer = memory(load(pe)["blocks"])
    root = boot.dt.ROOT
    address, size = struct.unpack("<QQ", cpu.read(cells, root, 16))
    assert cpu.read(cells, root, 28) == cpu.read(producer, root, 28)
    assert cpu.read(cells, address, size) == cpu.read(producer, address, size)
    add_storage(cells, cold)
    add_storage(cells, dict(enumerate(cpu.read(producer, CLOCK, 0xC8), CLOCK)))
    add_stack(c, cells, c["sp"] - 0x30, c["sp"])
    add_stack(c, cells, c["sp"] + 0x40, c["sp"] + 0x60)
    c["registers"][22] = denominator
    if own:
        assert c["origin"][22] == 23
        c["known_mask"] |= 1 << 22
        c["origin"][22] = 0
    c.update(
        blocks=cpu.blocks(cells),
        callback_signing="software-APIA-zero-EnIA",
        component_scope="thread endpoint plus callee-saved W22 and PE clock table",
        pe_source=str(pe),
        callee_saved_source=DENOMINATOR,
        retained_verified_bytes=list(range(c["sp"] - 16, c["sp"])),
    )
    return c


def sign(machine, c, pc, word, pointer, modifier, events):
    assert pc - B in (0x814FA5C, 0x8730C10, 0x84979BC, 0x807AC1C,
                      0x8038960, 0x80389B0, 0x80389FC) and word == 0xDAC10230
    assert c["callback_signing"] == "software-APIA-zero-EnIA"
    core, ar = machine._pac_cpu, pte.ar
    core.cpr_write(3, 0, 1, 0, 0, c["pauth"]["sctlr_el1"] | (1 << 31))
    core.cpr_write(3, 0, 2, 1, 0, 0)
    core.cpr_write(3, 0, 2, 1, 1, 0)
    core.mem_write(0x200000, struct.pack("<I", word))
    core.ctl_remove_cache(0x200000, 0x200004)
    core.reg_write(ar.UC_ARM64_REG_X16, pointer)
    core.reg_write(ar.UC_ARM64_REG_X17, modifier)
    core.emu_start(0x200000, 0, count=1)
    value = core.reg_read(ar.UC_ARM64_REG_X16)
    events.append(dict(kind=30, pc=pc, word=word, operand=pointer, modifier=modifier, value=value))
    return value


def original(c, words, decoded):
    def step(machine, pc, op, word, events):
        assert op == "pacia"
        ar = pte.ar
        pointer = machine.reg_read(ar.UC_ARM64_REG_X16)
        modifier = machine.reg_read(ar.UC_ARM64_REG_X17)
        value = sign(machine, c, pc, word, pointer, modifier, events)
        machine.reg_write(ar.UC_ARM64_REG_X16, value)
        return True

    return group.original(c, words, decoded, system=step)


def action(machine, c, words, events, kind, pc, operand, output):
    if kind == 30:
        word = int.from_bytes(words[pc], "little")
        output[0] = sign(machine, c, pc, word, operand, output[0], events)
    else:
        event = pte.pac(machine, c, kind, pc, operand, output[0], words)
        events.append(event)
        output[0] = event["value"]
    return 1


def run(root, out, name, clock_dir, lib, bound, denominator):
    words, decoded, cold = bound
    parent, clock = root / THREAD_PATH / name, root / "pe-clock" / clock_dir
    case = out / name
    co = case / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    stop = INVALID if clock_dir == "compact" else RETURN
    tc, cc = [inputs(parent, clock, side, denominator[side], cold, stop) for side in (False, True)]
    ip, tp = case / "input.json.gz", case / "timebase-target.json.gz"
    if not tp.exists():
        compressed(ip, tc)
        target = original(tc, words, decoded)
        assert target["status"] == 0 and target["stop"] == stop, (
            hex(target["stop"]),
            target["strict"],
            target["pending"][:1],
        )
        compressed(tp, dict(target, architecture=tc["architecture"]))
    assert load(ip) == tc
    target = load(tp)
    compressed(co / "own-input.json.gz", cc)
    own = phys.reference(lib, cc, words, system_action=action)
    own["architecture"] = cc["architecture"]
    compressed(co / "timebase-C.json.gz", own)
    report = phys.compare_state(cc, target, own, co / "difference.json")
    cells = memory(own["blocks"])
    hz, den = struct.unpack("<QQ", cpu.read(cells, cc["sp"] + 0x40, 16))
    words_out = struct.unpack("<4I", cpu.read(cells, RTC, 16))
    signed = int.from_bytes(cpu.read(cells, POINTER, 8), "little")
    assert signed == own["architecture_events"][0]["value"] and signed != CALLBACK
    assert hz == int.from_bytes(cpu.read(cells, CLOCK + 0x48, 8), "little") and den == 1
    if stop == RETURN:
        sec, usec, numer, denom = words_out
        assert sec == hz and usec == hz // 1000000
        assert numer * hz == denom * 1000000000
        assert target["frame"]["sp"] == tc["sp"]
    else:
        assert hz == 0 and not any(a[0] == "w" and RTC <= a[2] < RTC + 16 for a in target["accesses"])
    report.update(
        frequency_hz=hz,
        timebase_den=den,
        callback_returned=stop == RETURN,
        rtc_words=words_out,
        stop=hex(stop),
        callback_signing=cc["callback_signing"],
        callee_saved_W22=True,
        parser_returned=False,
        native_boot_admission=False,
    )
    save(co / "checks.json", report)
    print(
        name,
        report["status"],
        report["new_original_words"],
        report["ordered_accesses"],
        hz,
        words_out,
        hex(stop),
    )
    return report


def main():
    root, k = arguments()
    out = root / "timebase"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    bound = bind(
        k,
        out,
        [(DENOMINATOR, DENOMINATOR + 4), (ENTRY, RETURN), (CALLBACK, B + 0x8162604)],
        [(POINTER, 8), (RTC, 16)],
        ["pexpert/arm/pe_init.c:559-576", "osfmk/arm/rtclock.c:85-135"],
    )
    lib = phys.build_library(co)
    dp = out / "denominator.json.gz"
    if dp.exists():
        d = load(dp)
        denominator = d["target"]["frame"]["x"][22], d["reference"]["state"]["cpu"]["x"][22]
    else:
        denominator = produce_denominator(root, out, lib, *bound[:2])
    reports = {name: run(root, out, name, clock, lib, bound, denominator) for name, clock in CASES}
    save(out / "checks.json", dict(status="PASS", cases=reports))


if __name__ == "__main__":
    main()
