"""Run the nine machine_timeout_spec records from the first TIMEOUTS dispatch."""

from __future__ import annotations

import struct

import pmap_bootstrap_startup_dispatch_check as dispatch
import pmap_bootstrap_startup_lock_timeout as locks
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_startup_table_check as table
import pmap_bootstrap_startup_tail_check as tail
import pmap_bootstrap_startup_tunable as tunable
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, cpu, memory, phys, save, section

TIMEOUT, LOCK_TIMEOUT, FIRST_LOCK = tail.TIMEOUT, locks.ENTRY, B + 0x872FF20
SCALE_SET, SCALE = B + 0xABC7948, B + 0xABC7950
SPEC = struct.Struct("<QQQ32sQ")


def bind_specs(k, out, rows, cold, mutable):
    declarations = []
    for index, (subsystem, rank, func, arg) in rows.items():
        assert (subsystem, rank, func & 0xFFFFFFFF) == (2, 0, TIMEOUT - B)
        raw, source = section(k, arg, SPEC.size)
        _, default, unit, name, predicate = SPEC.unpack(raw)
        assert not predicate and unit == 0
        destination = sequence.pointer(raw, 0)
        clock.add_storage(cold, dict(enumerate(struct.pack("<Q", destination) + raw[8:], arg)))
        initial, backing = section(k, destination, 8)
        clock.add_storage(cold, dict(enumerate(initial, destination)))
        mutable.append((destination, 8))
        declarations.append(dict(record=index, argument=arg, source=source, raw=raw.hex(),
                                 name=name[:name.index(0)].decode(), default=default, unit=unit,
                                 variable=destination, initial=initial.hex(), backing=backing))
    assert len({item["variable"] for item in declarations}) == len(rows) == 9
    save(out / "timeout-specs.json", declarations)
    return declarations


def install_probe(k, out, pair):
    raw, source = section(k, dispatch.PROBE_SLOT, 8)
    fixup = int.from_bytes(raw, "little")
    assert (fixup >> 63, (fixup >> 49) & 3, (fixup >> 48) & 1, (fixup >> 32) & 0xFFFF) == (1, 0, 1, 0)
    assert (fixup >> 30) & 3 == 0
    target = table.CACHE_BASE + (fixup & 0x3FFFFFFF)
    assert target == dispatch.PROBE
    save(out / "stack-probe.json", dict(field=dispatch.PROBE_SLOT, raw=raw.hex(), source=source,
                                        target=target, modifier=dispatch.PROBE_SLOT, key=0))
    word = int.from_bytes(k.word(table.SIGN_PC)[0], "little")
    for c in pair:
        cells = memory(c["blocks"])
        signer = table.Signer(c, word)
        pointer = signer.sign(target, dispatch.PROBE_SLOT)
        clock.add_storage(cells, dict(enumerate(struct.pack("<Q", pointer), dispatch.PROBE_SLOT)))
        c["blocks"] = cpu.blocks(cells)


def bind(k, out, pair, rows):
    spans = [(TIMEOUT, B + 0x80336F0), (dispatch.PROBE, B + 0x8724ECC),
             (B + 0x7FC0C00, B + 0x7FC0C20), (B + 0x7FC0CFC, B + 0x7FC0D28),
             (B + 0x7FC68C0, B + 0x7FC6924), (B + 0x8125F28, B + 0x8126044),
             (B + 0x7FC0A50, B + 0x7FC0B2C)]
    mutable = [(SCALE_SET, 1), (SCALE, 8)]
    storage = [*mutable, (B + 0x70AFF30, 16), (B + 0x704F300, 64),
               (B + 0x704F4AA, 13), (B + 0x704F56A, 24)]
    words, decoded, cold = clock.bind(
        k, out, spans, storage, ["osfmk/kern/machine.c:1305-1495", "osfmk/kern/startup.h:480-537"],
    )
    specs = bind_specs(k, out, rows, cold, mutable)
    sequence.fill_mutable(pair, cold, mutable)
    install_probe(k, out, pair)
    tw, td, _ = tunable.bind(k, out / "parser", ())
    dw, dd, receipt = dispatch.dt.dt.bind(k)
    save(out / "secure-dt.json", receipt)
    loop = out / "loop"
    loop.mkdir(exist_ok=True)
    lw, ld, _ = sequence.bind_loop(k, loop)
    return (words | tw | dw | lw, decoded | td | dd | ld, cold), specs


def check_names(own, specs, sp):
    # Reconstruct each successive quartet from writes on the C stack at
    # the first lookup. The next callback reuses all four addresses.
    stack = {}
    names = []
    for mode, pc, addr, size, raw, _ in own["accesses"]:
        if mode == "w" and sp - 0x160 <= addr < sp - 0xC0:
            stack.update(enumerate(bytes.fromhex(raw), addr))
        if mode == "w" and pc == B + 0x80332CC and addr == sp - 0x78:
            name = specs[len(names)]["name"].encode()
            boot = b"ml-timeout-" + name
            for offset, suffix in [(0xE0, name), (0x100, name + b"-scale"),
                                   (0x130, boot), (0x160, boot + b"-scale")]:
                assert cpu.read(stack, sp - offset, len(suffix) + 1) == suffix + b"\0"
            names.append(name.decode())
            stack.clear()
    assert len(names) == len(specs)
    return names


def run_specs(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    pair, rows = sequence.inputs(parent, TIMEOUT, LOCK_TIMEOUT, 241, 249)
    for c in pair:
        c["startup_callbacks"] = [TIMEOUT]
    bound, specs = bind(k, out, pair, rows)
    target, own, report = sequence.run(out, lib, bound, pair)
    cells = sequence.check_loop(pair[1], own, report, rows, LOCK_TIMEOUT)
    names = check_names(own, specs, pair[1]["sp"])
    stores = [(a, int.from_bytes(bytes.fromhex(data), "little"))
              for mode, pc, a, n, data, _ in own["accesses"] if mode == "w" and pc == B + 0x80336A4]
    assert stores == [(spec["variable"], spec["default"]) for spec in specs]
    for address, value in stores:
        assert cpu.read(cells, address, 8) == struct.pack("<Q", value)
    probes = [e["pc"] for e in own["architecture_events"] if e["pc"] in dispatch.PROBE_CALLS]
    assert probes == list(dispatch.PROBE_CALLS) * len(specs)
    trace = target["trace"]
    # SecureDTLookupEntry itself calls the property reader while walking
    # node names. Only the two calls made by machine.c query global-scale.
    direct = sum(trace.count(B + pc) for pc in (0x8033520, 0x803356C))
    nested = trace.count(B + 0x8700B90)
    assert trace.count(dispatch.LOOKUP) == direct == 2 * len(specs)
    assert trace.count(dispatch.PROPERTY) == nested + direct
    assert trace.count(B + 0x80332EC) == trace.count(B + 0x8033310) == len(specs)
    assert trace.count(B + 0x870136C) == 3 * len(specs)
    assert trace.count(B + 0x8724EC4) == len(probes)
    assert cpu.read(cells, SCALE_SET, 1) == b"\0"
    report.update(timeout_ticks=dict(zip(names, (v for _, v in stores))), stack_probes=len(probes),
                  dt_lookup_calls=trace.count(dispatch.LOOKUP), scale_property_calls=direct,
                  traversal_property_calls=nested,
                  boot_argument_scans=trace.count(B + 0x870136C), global_scale_set=False)
    sequence.finish(out, report)


def run_locks(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair, rows = sequence.inputs(parent, LOCK_TIMEOUT, FIRST_LOCK, 250, 250)
    assert rows[250][:2] == (2, 0x7FFFFFFF) and rows[250][3] == 0
    for c in pair:
        c["startup_callbacks"] = [LOCK_TIMEOUT]
        c["sample"] = dispatch.early.SAMPLE + 3 * dispatch.TICK
    words, decoded, cold = locks.bind(k, out)
    sequence.fill_mutable(pair, cold, [(locks.USEC, 24)])
    tw, td, _ = tunable.bind(k, out / "parser", ())
    pw, pd, storage = tail.phase_binding(k, out / "phase", 3, b"locks")
    clock.add_storage(cold, storage)
    target, own, report = sequence.run(out, lib, (words | tw | pw, decoded | td | pd, cold), pair)
    cells = sequence.check_loop(pair[1], own, report, rows, FIRST_LOCK, next_label=b"locks")
    initial = memory(pair[1]["blocks"])
    divisor = int.from_bytes(cpu.read(initial, locks.RTC, 4), "little")
    lock, ticket, mutex = struct.unpack("<QQQ", cpu.read(initial, locks.LOCK, 24))
    assert divisor == 24000000 and (lock, ticket, mutex) == (6000000, 3000000, 240)
    writes = [(pc, address, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, address, width, raw, _ in own["accesses"]
              if mode == "w" and B + 0x8736B94 <= pc < B + 0x8736D80 and address >= B]
    usec = lock * 1000000 // divisor
    assert writes == [(B + 0x8736C6C, locks.USEC, usec), (B + 0x8736CC8, locks.TICKET, lock >> 1),
                      (B + 0x8736D34, locks.LOW, mutex), (B + 0x8736D3C, locks.HIGH, mutex)]
    assert struct.unpack("<QQQ", cpu.read(cells, locks.USEC, 24)) == (usec, mutex, mutex)
    assert target["trace"].count(B + 0x870136C) == 4
    assert cpu.read(cells, dispatch.PHASE, 4) == struct.pack("<I", 2)
    assert cpu.read(cells, dispatch.LOGGED, 4) == struct.pack("<I", 3)
    report.update(lock_timeout_usec=usec, ticket_timeout_ticks=lock >> 1,
                  low_mutex_spin_ticks=mutex, high_mutex_spin_ticks=mutex, rtc_hz=divisor,
                  boot_argument_scans=4, completed_records=250)
    sequence.finish(out, report)


def main():
    root, k = clock.arguments()
    parent = root / "startup-tunable-tail/records-193-240"
    out = root / "startup-timeouts"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    sources = [sequence.HERE / "pmap_bootstrap_dt.c", sequence.HERE / "pmap_bootstrap_startup_sequence.c"]
    lib = phys.build_library(co, extra_sources=sources)
    run_specs(k, parent, out / "records-241-249", lib)
    run_locks(k, out / "records-241-249", out / "record-250", lib)


if __name__ == "__main__":
    main()
