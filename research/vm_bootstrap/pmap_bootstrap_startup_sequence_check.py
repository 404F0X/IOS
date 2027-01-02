"""Run successive startup records on the CPU6 arm_init thread."""

from __future__ import annotations

import struct
from pathlib import Path

import pmap_bootstrap_startup_dispatch_check as dispatch
import pmap_bootstrap_startup_sort_check as sort
import pmap_bootstrap_startup_stack as stack
import pmap_bootstrap_startup_tunable as tunable
import pmap_bootstrap_startup_uuid as kernel_uuid
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, compressed, cpu, load, memory, phys, save, section
from pmap_bootstrap_startup_dispatch_check import (
    CALL, CURSOR, DT_TUNABLE, HEAD, PHASE, RETURN, TABLE, TUNABLE,
)
from pmap_bootstrap_startup_table_check import CACHE_BASE

HERE = Path(__file__).resolve().parent
PERCPU, STACK, PANIC = B + 0x872CE18, B + 0x8052C14, B + 0x872CEB0
ROW = struct.Struct("<IIQQ")


def pointer(raw, offset):
    value = struct.unpack_from("<Q", raw, offset)[0]
    assert value and not value >> 63 and (value >> 30) & 0x1FFFFF == 0
    return CACHE_BASE + (value & 0x3FFFFFFF)


def read_string(k, address):
    _, bounds = section(k, address, 1)
    raw, _ = section(k, address, min(256, int(bounds["end"], 16) - address))
    return raw[:raw.index(0) + 1]


def inputs(parent, start, end, first, last):
    pair = [sort.resume(parent, "step", own, start, end) for own in (False, True)]
    records = []
    for c in pair:
        cells = memory(c["blocks"])
        cursor = int.from_bytes(cpu.read(cells, CURSOR, 8), "little")
        assert cursor == TABLE + ROW.size * (first - 1)
        records.append(cpu.read(cells, cursor, ROW.size * (last - first + 1)))
        c["component_scope"] = f"CPU6 startup records {first}-{last}"
        c["startup_callbacks"] = [PERCPU, STACK, PANIC]
    assert records[0] == records[1]
    return pair, dict(enumerate(ROW.iter_unpack(records[0]), first))


def bind_loop(k, out):
    spans = [(HEAD, B + 0x8730D00), (B + 0x805340C, B + 0x80534B0)]
    return clock.bind(k, out, spans, [], ["osfmk/kern/startup.c:348-419"])


def bind_tunables(k, out, rows, defaults):
    ordinary, declarations, cold = [], [], {}
    for index, (subsystem, rank, func, spec) in rows.items():
        assert subsystem == 1
        if func & 0xFFFFFFFF == TUNABLE - B:
            ordinary.append(spec)
            continue
        assert func & 0xFFFFFFFF == DT_TUNABLE - B
        raw, source = section(k, spec, 48)
        data = bytearray(raw)
        texts = []
        for offset in (0, 8, 24, 32):
            dest = pointer(raw, offset)
            struct.pack_into("<Q", data, offset, dest)
            if offset != 32:
                text = read_string(k, dest)
                texts.append(text[:-1].decode())
                clock.add_storage(cold, dict(enumerate(text, dest)))
        path, key, argument = texts
        assert path.lstrip("/") == "defaults" and data[16] == 0
        length = struct.unpack_from("<I", data, 40)[0]
        variable = struct.unpack_from("<Q", data, 32)[0]
        assert length in (4, 8)
        clock.add_storage(cold, dict(enumerate(data, spec)))
        # Only the untouched initial storage for a present property is
        # admitted. The value itself must come from the running tree.
        initial = None
        if key.encode() in defaults:
            initial, var_source = section(k, variable, length)
            clock.add_storage(cold, dict(enumerate(initial, variable)))
            initial = dict(raw=initial.hex(), source=var_source)
        declarations.append(dict(index=index, spec=spec, raw=raw.hex(), source=source,
                                 path=path, key=key, argument=argument, length=length,
                                 variable=variable, initial=initial))
    assert len(ordinary) == 93 and len(declarations) == 10
    save(out / "dt-specs.json", declarations)
    tw, td, tc = tunable.bind(k, out, ordinary)
    clock.add_storage(cold, tc)
    dw, dd, receipt = dispatch.dt.dt.bind(k)
    save(out / "secure-dt.json", receipt)
    spans = [(DT_TUNABLE, TUNABLE), (B + 0x7FC0A50, B + 0x7FC0B2C)]
    impl = out / "dt-callback"
    impl.mkdir(exist_ok=True)
    cw, cd, _ = clock.bind(k, impl, spans, [], ["osfmk/kern/startup.c:302-348"])
    lw, ld, _ = bind_loop(k, out)
    return (tw | dw | cw | lw, td | dd | cd | ld, cold), declarations


def run(out, lib, bound, pair, *, missing_register=None, missing_memory=None):
    words, decoded, cold = bound
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    for c in pair:
        cells = memory(c["blocks"])
        clock.add_storage(cells, cold)
        c["blocks"] = cpu.blocks(cells)
    tc, cc = pair
    tp = out / "step-target.json.gz"
    saved_target = tp.exists()
    if saved_target:
        assert load(out / "input.json.gz") == tc
        target = load(tp)
    else:
        compressed(out / "input.json.gz", tc)
        target = dispatch.original(tc, words, decoded, limit=150000)
    if missing_memory is not None:
        pc, address, width = missing_memory
        expected = (1, pc, [[1, pc, address, width]])
    elif missing_register is None:
        expected = (0, tc["stop_pc"], [])
    else:
        word = int.from_bytes(words[missing_register], "little")
        assert decoded[missing_register][0] == "mrs"
        expected = (3, missing_register, [[3, missing_register, word, 0]])
    if (target["status"], target["stop"], target["strict"]) != expected:
        compressed(out / "step-incomplete-target.json.gz", dict(target, architecture=tc["architecture"]))
    assert (target["status"], target["stop"], target["strict"]) == expected, (
        hex(target["stop"]), target["strict"], target["pending"][:1]
    )
    if not saved_target:
        compressed(tp, dict(target, architecture=tc["architecture"]))
        print(out.name, "guest", target["instructions"], hex(target["stop"]))
    compressed(co / "own-input.json.gz", cc)
    own = phys.reference(lib, cc, words, system_action=dispatch.action, sequence=True)
    compressed(co / "step-C.json.gz", dict(own, architecture=cc["architecture"]))
    report = phys.compare_state(cc, target, own, co / "difference.json", target_input=tc)
    assert target.get("architecture", tc["architecture"]) == cc["architecture"]
    report.update(entry=hex(cc["entry"]), stop=hex(target["stop"]), native_boot_admission=False)
    return target, own, report


def check_loop(cc, own, report, rows, expected_callback, *, next_label=None):
    cells = memory(own["blocks"])
    before = memory(cc["blocks"])
    moves = [(pc, int.from_bytes(bytes.fromhex(raw), "little"))
             for mode, pc, address, size, raw, origin in own["accesses"]
             if mode == "w" and address == CURSOR]
    assert moves == [(B + 0x8730CF8, TABLE + i * ROW.size) for i in rows]
    cursor = TABLE + max(rows) * ROW.size
    assert int.from_bytes(cpu.read(cells, CURSOR, 8), "little") == cursor
    assert cpu.read(cells, TABLE, 66768) == cpu.read(before, TABLE, 66768)
    frame = own["state"]["cpu"]
    assert frame["sp"] == cc["sp"] and frame["x"][22] == cursor
    calls = [event["value"] for event in own["architecture_events"] if event["pc"] == CALL]
    expected = [B + (r[2] & 0xFFFFFFFF) for r in rows.values()]
    if cc["entry"] != HEAD:
        assert expected.pop(0) == cc["entry"]
    if expected_callback is not None:
        assert frame["x"][30] == RETURN
        assert frame["x"][0] == int.from_bytes(cpu.read(cells, cursor + 16, 8), "little")
        expected.append(expected_callback)
        report["next_arg"] = hex(frame["x"][0])
    else:
        assert own["result"]["stop"] == B + 0x8730D00
        assert int.from_bytes(cpu.read(cells, cursor, 4), "little") > frame["x"][19]
    assert calls == expected
    early = dispatch.early
    for address, length in [(early.RECORD, 128), (dispatch.TICKS, 8), (dispatch.SWAP, 4)]:
        assert cpu.read(cells, address, length) == cpu.read(before, address, length)
    for address in (early.INDEX, dispatch.LOGGED, PHASE):
        prior = int.from_bytes(cpu.read(before, address, 4), "little")
        current = int.from_bytes(cpu.read(cells, address, 4), "little")
        assert current == prior + int(next_label is not None)
    if next_label is not None:
        index = int.from_bytes(cpu.read(before, early.INDEX, 4), "little")
        record = early.RECORD + 64 * index
        assert cpu.read(cells, early.RECORD, 64 * index) == cpu.read(before, early.RECORD, 64 * index)
        stamp = int.from_bytes(cpu.read(cells, record, 8), "little")
        prior = int.from_bytes(cpu.read(before, record - 64, 8), "little")
        assert stamp == prior + dispatch.TICK == cc["sample"]
        assert cpu.read(cells, record + 8, 40) == next_label.ljust(40, b"\0")
        assert cpu.read(cells, record + 48, 4) == struct.pack("<I", 0x07020010)
        report.update(logged_subsystem=next_label.decode(), trace_index=index + 1,
                      software_counter=hex(stamp))
    report.update(first=min(rows), last=max(rows), cursor=hex(cursor), cursor_stores=len(moves),
                  architecture_events=len(own["architecture_events"]))
    return cells


def check_properties(own, cells, declarations):
    copies = {}
    for mode, pc, address, width, raw, _ in own["accesses"]:
        if mode != "w" or address < B or address in (CURSOR, PHASE):
            continue
        assert pc in (B + 0x7FC0AFC, B + 0x7FC0B14)
        for j, value in enumerate(bytes.fromhex(raw)):
            assert address + j not in copies
            copies[address + j] = value
    hits = {}
    for item in declarations:
        name = item["key"]
        if item["initial"] is None:
            continue
        dest, width = item["variable"], item["length"]
        data = bytes(copies.pop(dest + offset) for offset in range(width))
        assert cpu.read(cells, dest, width) == data
        hits[name] = int.from_bytes(data, "little")
    assert not copies
    return hits


def finish(out, report):
    save(out / "C-v1/checks.json", report)
    print(out.name, report["status"], report["new_original_words"], report["ordered_accesses"],
          report["stop"], report.get("cursor"))


def run_tunables(k, root, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    parent = root / "startup-dispatch"
    pair, rows = inputs(parent / "record-58-advance", HEAD, PERCPU, 59, 161)
    lookup = load(parent / "record-4-dt/lookup/C-v1/checks.json")
    tree = memory(pair[1]["blocks"])
    defaults = dict(dispatch.node_properties(tree, int(lookup["node"], 16)))
    bound, declarations = bind_tunables(k, out, rows, defaults)
    target, own, report = run(out, lib, bound, pair)
    cells = check_loop(pair[1], own, report, rows, PERCPU)
    hits = check_properties(own, cells, declarations)
    expected = {item["key"]: int.from_bytes(defaults[item["key"].encode()], "little")
                for item in declarations if item["key"].encode() in defaults}
    assert len(hits) == 4 and hits == expected
    assert target["trace"].count(dispatch.LOOKUP) == 10
    assert target["trace"].count(B + 0x8730DE4) == 10
    assert target["trace"].count(B + 0x870136C) == len(rows)
    report.update(defaults_writes=hits, dt_misses=len(declarations) - len(hits),
                  boot_argument_scans=len(rows))
    finish(out, report)


def percpu_slots(k, out, rows, cold):
    slots = []
    for index, (_, _, func, slot) in rows.items():
        if func & 0xFFFFFFFF != PERCPU - B:
            continue
        raw, source = section(k, slot, 8)
        base = pointer(raw, 0)
        clock.add_storage(cold, dict(enumerate(struct.pack("<Q", base), slot)))
        slots.append(dict(record=index, address=slot, raw=raw.hex(), source=source, base=base))
    save(out / "percpu-declarations.json", slots)
    return slots


def fill_mutable(pair, cold, ranges):
    for c in pair:
        cells = memory(c["blocks"])
        for address, length in ranges:
            for a in range(address, address + length):
                cells.setdefault(a, cold[a])
        c["blocks"] = cpu.blocks(cells)
    for address, length in ranges:
        for a in range(address, address + length):
            del cold[a]


def run_percpu(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    pair, rows = inputs(parent, PERCPU, PANIC, 162, 191)
    sw, sd, cold = stack.bind(k, out)
    pw, pd, _ = clock.bind(
        k, out, [(PERCPU, PERCPU + 32)], [], ["osfmk/kern/percpu.h:88-126"]
    )
    parser_dir = out / "parser"
    tw, td, _ = tunable.bind(k, parser_dir, ())
    loop_dir = out / "loop"
    loop_dir.mkdir(exist_ok=True)
    lw, ld, _ = bind_loop(k, loop_dir)
    assert rows[175][2] & 0xFFFFFFFF == STACK - B and rows[175][3] == 0
    slots = percpu_slots(k, out, rows, cold)
    assert len(slots) == 29
    fill_mutable(pair, cold, stack.MUTABLE_STORAGE)
    bound = sw | pw | tw | lw, sd | pd | td | ld, cold
    target, own, report = run(out, lib, bound, pair)
    cells = check_loop(pair[1], own, report, rows, PANIC)
    check_percpu(pair[1], own, report, cells, slots)
    size = int.from_bytes(cpu.read(cells, stack.SIZE, 8), "little")
    addr_mask, kernel_mask = struct.unpack("<QQ", cpu.read(cells, stack.ADDRESS_MASK, 16))
    assert (size, addr_mask, kernel_mask) == (0x4000, 0x3FFF, 0xFFFFFFFFFFFFC000)
    assert target["trace"].count(STACK) == target["trace"].count(B + 0x870136C) == 1
    report.update(kernel_stack_size=size, stack_addr_mask=hex(addr_mask), kernel_stack_mask=hex(kernel_mask))
    finish(out, report)


def check_percpu(frame, own, report, cells, slots):
    initial = memory(frame["blocks"])
    thread = frame["architecture"]["tpidr_el1"]
    cpu_data = int.from_bytes(cpu.read(initial, thread + 0x1A0, 8), "little")
    number = int.from_bytes(cpu.read(initial, cpu_data, 2), "little", signed=True)
    assert number == 6
    events = [e for e in own["architecture_events"] if e["pc"] == PERCPU + 8]
    assert len(events) == len(slots) and all(e["value"] == thread for e in events)
    slot_writes = [(address, int.from_bytes(bytes.fromhex(raw), "little"))
                   for mode, pc, address, n, raw, _ in own["accesses"] if pc == PERCPU + 24]
    assert slot_writes == [(s["address"], s["base"] - (number << 14)) for s in slots]
    for address, value in slot_writes:
        assert int.from_bytes(cpu.read(cells, address, 8), "little") == value
    report.update(thread=hex(thread), cpu_data=hex(cpu_data), logical_cpu=number,
                  adjusted_slots=len(slots), offset=hex(number << 14))


def run_uuid(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair, rows = inputs(parent, PANIC, kernel_uuid.STOP, 192, 192)
    assert rows[192][2] & 0xFFFFFFFF == PANIC - B
    bound = kernel_uuid.bind(k, out)
    target, own, report = run(out, lib, bound, pair)
    source = load(out / "uuid-source.json")
    cells = memory(own["blocks"])
    frame = own["state"]["cpu"]
    address = int.from_bytes(cpu.read(cells, kernel_uuid.UUID_SLOT, 8), "little")
    raw = cpu.read(cells, address, 16)
    assert address == source["expected_uuid_pointer"] and raw.hex() == source["expected_uuid_bytes"]
    assert frame["sp"] == pair[1]["sp"] - 0x100
    assert frame["x"][:3] == [kernel_uuid.UUID_STRING, 37, kernel_uuid.FORMAT]
    assert frame["x"][30] == B + 0x85CB654
    values = struct.unpack("<16Q", cpu.read(cells, frame["sp"], 128))
    assert values == tuple(raw)
    assert not any(m == "w" and a == CURSOR for m, pc, a, *_ in own["accesses"])
    assert target["trace"].count(B + 0x872CEE4) == len(source["header"]["traversed_commands"])
    report.update(uuid_pointer=hex(address), uuid_bytes=raw.hex(), variadic_words=len(values),
                  commands_scanned=len(source["header"]["traversed_commands"]),
                  cursor=hex(frame["x"][22]), callback_returned=False)
    finish(out, report)


def main():
    root, k = clock.arguments()
    out = root / "startup-sequence"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    sources = [HERE / "pmap_bootstrap_dt.c", HERE / "pmap_bootstrap_startup_sequence.c"]
    lib = phys.build_library(co, extra_sources=sources)
    first, second = out / "records-59-161", out / "records-162-191"
    run_tunables(k, root, first, lib)
    run_percpu(k, first, second, lib)
    run_uuid(k, second, out / "record-192-uuid", lib)


if __name__ == "__main__":
    main()
