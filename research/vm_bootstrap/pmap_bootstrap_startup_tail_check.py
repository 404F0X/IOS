"""Complete TUNABLES on the arm_init caller and enter the TIMEOUTS phase."""

from __future__ import annotations

import struct

import pmap_bootstrap_early_trace_check as early
import pmap_bootstrap_startup_dispatch_check as dispatch
import pmap_bootstrap_startup_parameters as parameters
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_startup_sfi as sfi
import pmap_bootstrap_startup_table_check as table
import pmap_bootstrap_startup_tunable as tunable
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, cpu, memory, phys, save, section

SK, CONSOLE, TIMEOUT = B + 0x872D318, B + 0x8738414, B + 0x8033060
SFI, DOMAIN = B + 0x873090C, B + 0x87309B8
CLASSES, SK_STATUS, DISABLE_SERIAL = B + 0xAB56280, B + 0xABA5DA0, B + 0x7AD54C0


def phase_binding(k, out, subsystem, label):
    out.mkdir(parents=True, exist_ok=True)
    name = dispatch.NAME + 8 * (subsystem - 1)
    raw, source = section(k, name, 8)
    dest = sequence.pointer(raw, 0)
    spans = [(dispatch.HEAD, B + 0x8730D00), (B + 0x805340C, B + 0x80534B0), *early.TRACE_SPANS]
    words, decoded, cold = clock.bind(
        k, out, spans, [(early.RECORD + 64 * subsystem, 64), (dest & ~15, 32)],
        ["osfmk/kern/startup.c:348-419", "bsd/kern/kdebug.c:856", "research/xnu_trace/check.py:41"],
    )
    assert cpu.read(cold, dest, len(label) + 1) == label + b"\0"
    clock.add_storage(cold, dict(enumerate(struct.pack("<Q", dest), name)))
    save(out / "subsystem-name.json", dict(
        field=hex(name), raw=raw.hex(), source=source, address=hex(dest), label=label.decode(),
    ))
    return words, decoded, cold


def bind(k, out, pair, rows):
    spans = [(SK, SK + 36), (CONSOLE, CONSOLE + 88), (sequence.PERCPU, sequence.PERCPU + 32)]
    words, decoded, cold = clock.bind(
        k, out, spans, [(SK_STATUS, 4), (DISABLE_SERIAL, 1)],
        ["osfmk/kern/exclaves_boot.c:135-150", "pexpert/arm/pe_kprintf.c:37-55",
         "osfmk/kern/percpu.h:88-126"],
    )
    slots = sequence.percpu_slots(k, out, rows, cold)
    assert len(slots) == 24
    for code, ops, storage in (
        phase_binding(k, out / "phase", 2, b"timeouts"),
        tunable.bind(k, out / "parser", ()),
        parameters.bind(k, out),
        sfi.bind(k, out, rows),
    ):
        words.update(code)
        decoded.update(ops)
        clock.add_storage(cold, storage)
    mutable = (*parameters.MUTABLE_STORAGE, *sfi.MUTABLE_STORAGE, (SK_STATUS, 4), (DISABLE_SERIAL, 1))
    sequence.fill_mutable(pair, cold, mutable)
    word = int.from_bytes(k.word(table.SIGN_PC)[0], "little")
    for c in pair:
        signer = table.Signer(c, word)
        cells = memory(c["blocks"])
        clock.add_storage(cells, sfi.materialize({}, signer.sign))
        assert signer.requests == 16
        c["blocks"] = cpu.blocks(cells)
        c["sfi_declarations"] = signer.summary()
    return (words, decoded, cold), slots


def check_registrations(rows, cells, own, report):
    classes, domains = [], []
    for index, (_, _, func, arg) in rows.items():
        callback = B + (func & 0xFFFFFFFF)
        if callback == SFI:
            class_id = int.from_bytes(cpu.read(cells, arg, 4), "little")
            slot = CLASSES + 0x60 * class_id
            assert cpu.read(cells, slot + 0x24, 8) == struct.pack("<II", 0, 1)
            assert cpu.read(cells, slot + 0x48, 24) == cpu.read(cells, arg + 8, 24)
            classes.append(class_id)
        elif callback == DOMAIN:
            slot = int.from_bytes(cpu.read(cells, arg + 16, 8), "little")
            assert slot == arg + 32 - report["logical_cpu"] * 128
            domains.append(dict(record=index, domain=hex(arg), current_base=hex(slot)))
    assert sorted(classes) == list(range(1, 17)) and len(domains) == 4
    events = [e["value"] for e in own["architecture_events"] if e["pc"] == B + 0x8730A04]
    assert events == [int(report["thread"], 16)] * len(domains)
    report.update(sfi_class_ids=classes, smr_domains=domains)


def check_boot_config(before, cells, trace, report):
    args = int.from_bytes(cpu.read(before, B + 0x7AD54B0, 8), "little")
    assert cpu.read(before, args + 0xC0, 1) == b"\0"
    assert trace.count(SK) == 1 and B + 0x872D334 not in trace
    assert cpu.read(cells, SK_STATUS, 4) == cpu.read(before, SK_STATUS, 4)
    assert cpu.read(before, B + 0x7AD54C8, 4) == struct.pack("<I", 1)
    assert cpu.read(before, B + 0x7AD5578, 4) == bytes(4)
    assert trace.count(CONSOLE) == 1 and B + 0x8738440 not in trace
    assert cpu.read(cells, DISABLE_SERIAL, 1) == b"\x01"
    zone = int.from_bytes(cpu.read(cells, B + 0xAB2E26C, 4), "little")
    timeout = int.from_bytes(cpu.read(cells, B + 0x79D3A90, 4), "little")
    assert (zone, timeout) == (95, 5000)
    assert trace.count(B + 0x870136C) == 4 and trace.count(B + 0x84157C8) == 1
    for address, width in parameters.MUTABLE_STORAGE[2:]:
        assert cpu.read(cells, address, width) == bytes(width)
    report.update(sk_args=hex(args), sk_bootstrapped=False, disable_serial_output=True,
                  zone_map_jetsam_limit=zone, zone_exhausted_timeout=timeout, darkboot=0)


def main():
    root, k = clock.arguments()
    parent = root / "startup-format/record-192-advance"
    out = root / "startup-tunable-tail/records-193-240"
    co = out / "C-v1"
    if (co / "checks.json").exists():
        return
    co.mkdir(parents=True, exist_ok=True)
    pair, rows = sequence.inputs(parent, dispatch.HEAD, TIMEOUT, 193, 240)
    assert all(item[0] == 1 for item in rows.values())
    assert rows[206][2] & 0xFFFFFFFF == SK - B and rows[240][2] & 0xFFFFFFFF == CONSOLE - B
    for c in pair:
        c["startup_callbacks"] = [sequence.PERCPU, parameters.ZONE, SFI, SK,
                                  parameters.PARAMETERS, DOMAIN, CONSOLE]
        c["sample"] = early.SAMPLE + 2 * dispatch.TICK
    bound, slots = bind(k, out, pair, rows)
    sources = [sequence.HERE / "pmap_bootstrap_dt.c", sequence.HERE / "pmap_bootstrap_startup_sequence.c"]
    lib = phys.build_library(co, extra_sources=sources)
    target, own, report = sequence.run(out, lib, bound, pair)
    cells = sequence.check_loop(pair[1], own, report, rows, TIMEOUT, next_label=b"timeouts")
    sequence.check_percpu(pair[1], own, report, cells, slots)
    check_registrations(rows, cells, own, report)
    check_boot_config(memory(pair[1]["blocks"]), cells, target["trace"], report)
    assert cpu.read(cells, dispatch.PHASE, 4) == struct.pack("<I", 1)
    assert cpu.read(cells, dispatch.LOGGED, 4) == struct.pack("<I", 2)
    sequence.finish(out, report)


if __name__ == "__main__":
    main()
