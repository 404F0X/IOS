"""Continue the sorted startup table through logging and real callback dispatch."""

from __future__ import annotations

import struct

import pmap_bootstrap_arm_cache as cache
import pmap_bootstrap_arm_cpu_tail as cpu_tail
import pmap_bootstrap_dt_check as dt
import pmap_bootstrap_early_trace_check as early
import pmap_bootstrap_startup_sort_check as sort
import pmap_bootstrap_startup_tunable as tunable
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, compressed, cpu, group, load, memory, phys, pte, save, section
from pmap_bootstrap_startup_qsort import Architecture, GPR, TABLE
from pmap_bootstrap_startup_table_check import CACHE_BASE, CURSOR

HEAD, CALL, RETURN = B + 0x8730CC4, B + 0x8730CF0, B + 0x8730CF4
TUNABLE, DT_TUNABLE = B + 0x8730E98, B + 0x8730D20
LOOKUP, AFTER_LOOKUP = B + 0x8700A50, B + 0x8730D4C
PROPERTY, AFTER_PROPERTY = B + 0x8700D6C, B + 0x8730DE8
SWAP = B + 0xAB9AA90
SMR, MICROS, TICKS = B + 0x8730A90, B + 0xABC80D0, B + 0xABC80D8
DT_RECORDS = {
    4: (B + 0xAB263F8, b"/defaults", b"kern.memstat_more_free_mb", b"memorystatus_more_free_offset_mb"),
    5: (B + 0xAB26458, b"/defaults", b"kern.swap_all_apps", b"kern.swap_all_apps"),
    52: (B + 0xAB267D0, b"/chosen", b"research-enabled", b"srd_fusing"),
}
LOGGED, PHASE, NAME = B + 0xABC8120, B + 0x7A92E04, B + 0x79D2FA0
TICK = 24  # research/xnu_trace/check.py:41, software counter increment per read
PROBE_SLOT, PROBE = B + 0x79C4000, B + 0x8724E98
PROBE_CALLS = (B + 0x80330F4, B + 0x803316C, B + 0x80331E4, B + 0x8033264)


def bind(k, out):
    raw, provenance = section(k, NAME, 8)
    name_word = int.from_bytes(raw, "little")
    assert name_word >> 30 & 0x1FFFFF == 0 and name_word >> 63 == 0
    label = CACHE_BASE + (name_word & 0x3FFFFFFF)
    spans = [(sort.DISPATCH, B + 0x8730D00), (B + 0x805340C, B + 0x80534B0), *early.TRACE_SPANS]
    words, decoded, cold = clock.bind(
        k, out, spans, [(PHASE, 4), (LOGGED, 4), (early.RECORD + 64, 64), (label & ~15, 32)],
        ["osfmk/kern/startup.c:213-215,348-419", "bsd/kern/kdebug.c:856", "research/xnu_trace/check.py:41"],
    )
    assert cpu.read(cold, label, 9) == b"tunables\0"
    clock.add_storage(cold, dict(enumerate(struct.pack("<Q", label), NAME)))
    save(out / "subsystem-name.json", dict(
        field=hex(NAME), raw=raw.hex(), source=provenance, address=hex(label), label="tunables",
    ))
    return words, decoded, cold


def bind_dt(k, out, index):
    out.mkdir(parents=True, exist_ok=True)
    address, path, key, argument = DT_RECORDS[index]
    storage = [(SWAP, 4)] if index == 5 else []
    words, decoded, cold = clock.bind(
        k, out, [(DT_TUNABLE, TUNABLE)], storage, ["osfmk/kern/startup.c:302-348"]
    )
    raw, provenance = section(k, address, 48)
    spec = bytearray(raw)
    strings = {0: path, 8: key, 24: argument}
    for offset in (0, 8, 24, 32):
        value = struct.unpack_from("<Q", raw, offset)[0]
        assert value and value >> 30 & 0x1FFFFF == 0 and not value >> 63
        dest = CACHE_BASE + (value & 0x3FFFFFFF)
        struct.pack_into("<Q", spec, offset, dest)
        if offset in strings:
            text, _ = section(k, dest, len(strings[offset]) + 1)
            assert text == strings[offset] + b"\0"
            clock.add_storage(cold, dict(enumerate(text, dest)))
    assert not spec[16] and struct.unpack_from("<I", spec, 40)[0] == 4
    clock.add_storage(cold, dict(enumerate(spec, address)))
    dw, dd, proof = dt.dt.bind(k)
    save(out / "secure-dt.json", proof)
    save(out / "dt-spec.json", dict(address=hex(address), raw=raw.hex(), data=spec.hex(), source=provenance))
    return words | dw, decoded | dd, cold


def initial_input(root, own, cold):
    parent = root / "startup-sort/dispatch"
    c = sort.resume(parent, "dispatch", own, sort.DISPATCH, TUNABLE)
    cells = memory(c["blocks"])
    declaration = load(root / "startup-table/source.json")["cursor_declaration"]
    cursor = int(declaration["decoded_C"], 16) if own else declaration["format8"]["target"]
    assert cursor == TABLE and not any(CURSOR + j in cells for j in range(8))
    clock.add_storage(cells, dict(enumerate(struct.pack("<Q", cursor), CURSOR)))
    assert cpu.read(cells, early.INDEX, 4) == struct.pack("<I", 1)
    assert cpu.read(cells, early.RECORD + 8, 32) == early.LABEL.ljust(32, b"\0")
    clock.add_storage(cells, cold)
    c["blocks"] = cpu.blocks(cells)
    c["sample"] = early.SAMPLE + TICK
    c["startup_call"] = True
    return c


def authenticate(machine, c, pc, word, pointer, modifier, events):
    if pc in PROBE_CALLS:
        assert (word, modifier) == (0xD73F0A11, PROBE_SLOT)
        allowed = (PROBE,)
    else:
        assert (pc, word, modifier) == (CALL, 0xD73F0911, 0x2ABE)
        allowed = (TUNABLE, DT_TUNABLE, SMR, c["stop_pc"], *c.get("startup_callbacks", ()))
    if not hasattr(machine, "_dispatch_cpu"):
        machine._dispatch_cpu = Architecture(c, {})
    dest = machine._dispatch_cpu.branch(word, pointer, modifier)
    assert dest in allowed, hex(dest)
    events.append(dict(kind=31, pc=pc, word=word, operand=pointer, modifier=modifier, value=dest))
    return dest


def system_write(c, events, kind, pc, word, operand):
    if kind == 34:
        assert pc == B + 0x814FB4C and word == operand == 0xD500419F
        c["architecture"]["pan"] = 1
    elif kind == 32 and pc in cpu_tail.WRITES:
        expected, name = cpu_tail.WRITES[pc]
        assert word == expected
        c["architecture"][name] = operand
    elif kind == 32:
        assert cache.SELECTORS[pc] == (word, word & 31)
    else:
        assert kind == 33 and cache.ISBS[pc] == word == operand
        pending = events[-1]
        assert pending["kind"] == 32 and pending["pc"] == pc - 4
        c["architecture"]["csselr_el1"] = pending["operand"]
    events.append(dict(kind=kind, pc=pc, word=word, operand=operand))
    return True


def original(c, words, decoded, *, limit=20000):
    def system(machine, pc, op, word, events):
        if op == "msr" and pc == B + 0x814FB4C:
            return system_write(c, events, 34, pc, word, word)
        if op == "msr":
            return system_write(c, events, 32, pc, word, machine.reg_read(GPR[word & 31]))
        if op == "isb":
            return system_write(c, events, 33, pc, word, word)
        if op == "pacia":
            signed = clock.sign(machine, c, pc, word, machine.reg_read(GPR[16]),
                                machine.reg_read(GPR[17]), events)
            machine.reg_write(GPR[16], signed)
            return True
        if op == "blraa":
            dest = authenticate(machine, c, pc, word, machine.reg_read(GPR[(word >> 5) & 31]),
                                machine.reg_read(GPR[17]), events)
            machine.reg_write(GPR[30], pc + 4)
            machine.reg_write(pte.ar.UC_ARM64_REG_PC, dest)
            return True
        assert op == "mrs"
        value = early.sysread(c, pc, word, events)
        if value is None:
            return False
        machine.reg_write(GPR[word & 31], value)
        return True

    return group.original(c, words, decoded, system=system, limit=limit)


def action(machine, c, words, events, kind, pc, operand, output):
    if kind in (32, 33, 34):
        return system_write(c, events, kind, pc, int.from_bytes(words[pc], "little"), operand)
    if kind == 31:
        word = int.from_bytes(words[pc], "little")
        output[0] = authenticate(machine, c, pc, word, operand, output[0], events)
        return 1
    return early.action(machine, c, words, events, kind, pc, operand, output)


def node_properties(cells, node):
    count = int.from_bytes(cpu.read(cells, node, 4), "little")
    addr = node + 8
    for _ in range(count):
        name, length = struct.unpack("<32sI", cpu.read(cells, addr, 36))
        yield name.rstrip(b"\0"), cpu.read(cells, addr + 36, length)
        addr += 36 + ((length + 3) & ~3)


def run(out, lib, bound, inputs):
    words, decoded, _ = bound
    tc, cc = inputs
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    path = out / "step-target.json.gz"
    if not path.exists():
        compressed(out / "input.json.gz", tc)
        target = original(tc, words, decoded)
        assert target["status"] == 0 and target["stop"] == tc["stop_pc"], (
            hex(target["stop"]), target["strict"], target["pending"][:1]
        )
        compressed(path, dict(target, architecture=tc["architecture"]))
    else:
        assert load(out / "input.json.gz") == tc
        target = load(path)
    compressed(co / "own-input.json.gz", cc)
    service = cc["entry"] in (LOOKUP, PROPERTY)
    batch = cc.get("follow_tunables", False)
    own = phys.reference(lib, cc, words, system_action=action, dt_service=service, follow_tunables=batch)
    compressed(co / "step-C.json.gz", dict(own, architecture=cc["architecture"]))
    report = phys.compare_state(cc, target, own, co / "difference.json", target_input=tc)
    cells = memory(own["blocks"])
    prior = memory(cc["blocks"])
    cursor = int.from_bytes(cpu.read(cells, CURSOR, 8), "little")
    moved = [row[1] for row in own["accesses"] if row[0] == "w" and row[2] == CURSOR]
    index = int.from_bytes(cpu.read(cells, early.INDEX, 4), "little")
    logged = int.from_bytes(cpu.read(cells, LOGGED, 4), "little")
    phase = int.from_bytes(cpu.read(cells, PHASE, 4), "little")
    assert (index, logged, phase) == (2, 1, 0)
    assert cpu.read(cells, early.RECORD, 64) == cpu.read(prior, early.RECORD, 64)
    second = cpu.read(cells, early.RECORD + 64, 64)
    assert second[8:48] == b"tunables".ljust(40, b"\0")
    assert struct.unpack_from("<I", second, 48)[0] == 0x07020010
    assert int.from_bytes(second[:8], "little") == int.from_bytes(cpu.read(cells, early.RECORD, 8), "little") + TICK
    prior_cursor = int.from_bytes(cpu.read(prior, CURSOR, 8), "little")
    if batch:
        count = cc["batch_count"]
        assert moved == [B + 0x8730CF8] * count and cursor == prior_cursor + 24 * count
        tails = target["trace"].count(B + 0x8730ED4)
        assert target["trace"].count(TUNABLE) == count
        assert target["trace"].count(B + 0x8730F0C) + tails == count
        assert cpu.read(cells, SWAP, 4) == cpu.read(prior, SWAP, 4) == struct.pack("<I", 1)
        assert all(a in (PHASE, CURSOR) or a < B for mode, pc, a, *_ in own["accesses"] if mode == "w")
        report.update(ordinary_returns=len(moved), string_tail_calls=tails)
    elif cc["entry"] == RETURN:
        assert moved == [B + 0x8730CF8] and cursor == prior_cursor + 24
    else:
        assert not moved and cursor == prior_cursor
    frame = own["state"]["cpu"]
    record = (cursor - TABLE) // 24 + 1
    if cc["entry"] == LOOKUP:
        node = int.from_bytes(cpu.read(cells, cc["registers"][2], 8), "little")
        assert frame["x"][0] == 1 and node != 0
        props = dict(node_properties(cells, node))
        _, path_name, key, _ = DT_RECORDS[record]
        assert props[b"name"] == path_name[1:] + b"\0"
        if record == 5:
            assert props[key] == struct.pack("<I", 1)
        else:
            assert key not in props
        report["node"] = hex(node)
        report["property_count"] = len(props)
    if cc["entry"] == PROPERTY:
        if record != 5:
            assert frame["x"][0] == 0xFFFFFFFF
            report["property_result"] = "absent"
        else:
            assert frame["x"][0] == 1
            data = int.from_bytes(cpu.read(cells, cc["registers"][2], 8), "little")
            assert cpu.read(cells, cc["registers"][3], 4) == struct.pack("<I", 4)
            assert cpu.read(cells, data, 4) == struct.pack("<I", 1)
            report.update(property_result="present", property_data=hex(data))
    if cc["entry"] == SMR:
        hz = int.from_bytes(cpu.read(prior, clock.RTC, 4), "little")
        us = int.from_bytes(cpu.read(cells, MICROS, 4), "little")
        ticks = int.from_bytes(cpu.read(cells, TICKS, 8), "little")
        assert hz == 24000000 and us == 5000 and ticks == hz * us // 1000000
        assert [(m, a, n) for m, pc, a, n, *_ in own["accesses"]] == [
            ("w", MICROS, 4), ("r", clock.RTC, 4), ("w", TICKS, 8)
        ]
        report.update(rtc_hz=hz, interval_us=us, interval_ticks=ticks)
    elif cc["stop_pc"] == RETURN:
        args = int.from_bytes(cpu.read(cells, B + 0x7AD5568, 8), "little")
        assert cpu.read(cells, args + 0x6C, 11) == b"cpumask=64\0"
        assert frame["x"][0] == 0 and target["trace"][-1] in (B + 0x8730F0C, B + 0x8730E54)
        writes = [(pc, a, n) for mode, pc, a, n, *_ in own["accesses"] if mode == "w" and a >= B]
        if cursor == TABLE + 4 * 24:
            assert writes == [(B + 0x7FC0B14, SWAP + j, 1) for j in range(4)]
            assert cpu.read(prior, SWAP, 4) == bytes(4) and cpu.read(cells, SWAP, 4) == struct.pack("<I", 1)
            report.update(variable=hex(SWAP), value=1)
        else:
            assert not writes
        report["boot_argument_matched"] = False
    if cc["stop_pc"] in (TUNABLE, DT_TUNABLE, SMR):
        assert frame["x"][30] == RETURN
        assert frame["x"][0] == int.from_bytes(cpu.read(cells, cursor + 16, 8), "little")
        report["callback_argument"] = hex(frame["x"][0])
    report.update(
        entry=hex(cc["entry"]), stop=hex(target["stop"]), cursor=hex(cursor),
        cursor_writers=[hex(pc) for pc in moved], phase=phase, logged=logged, index=index,
        software_counter=cc.get("sample"), native_boot_admission=False,
    )
    save(co / "checks.json", report)
    print(out.name, report["status"], report["new_original_words"], report["ordered_accesses"],
          report["stop"], "cursor", hex(cursor))
    return report


def advance(parent, out, lib, bound, start, end, *, batch_count=0):
    if (out / "C-v1/checks.json").exists():
        return out
    inputs = []
    for own in (False, True):
        c = sort.resume(parent, "step", own, start, end)
        c.pop("follow_tunables", None)
        c.pop("batch_count", None)
        if batch_count:
            c.update(follow_tunables=True, batch_count=batch_count)
        if bound[2]:
            cells = memory(c["blocks"])
            clock.add_storage(cells, bound[2])
            c["blocks"] = cpu.blocks(cells)
        inputs.append(c)
    run(out, lib, bound, inputs)
    return out


def ordinary_batch(parent, out, lib, k, loop, first, last, end):
    batch = out / f"records-{first}-{last}"
    if (batch / "C-v1/checks.json").exists():
        return batch
    cells = memory(load(parent / "C-v1/step-C.json.gz")["blocks"])
    count = last - first + 1
    records = cpu.read(cells, TABLE + (first - 1) * 24, count * 24)
    specs = [arg for sub, rank, func, arg in struct.iter_unpack("<IIQQ", records)]
    tw, td, declarations = tunable.bind(k, batch, specs)
    batch_code = tw | loop[0], td | loop[1], declarations
    return advance(parent, batch, lib, batch_code, HEAD, end, batch_count=count)


def main():
    root, k = clock.arguments()
    out = root / "startup-dispatch"
    co = out / "C-v1"
    co.mkdir(exist_ok=True, parents=True)
    bound = bind(k, out)
    lib = phys.build_library(co)
    inputs = [initial_input(root, side, bound[2]) for side in (False, True)]
    run(out, lib, bound, inputs)
    callback = tunable.bind(k, out)
    loop = bound[0], bound[1], {}
    parent = out
    for index in range(1, 4):
        parent = advance(parent, out / f"record-{index}-return", lib, callback, TUNABLE, RETURN)
        parent = advance(parent, out / f"record-{index}-advance", lib, loop, RETURN, HEAD)
        dest = TUNABLE if index < 3 else DT_TUNABLE
        parent = advance(parent, out / f"record-{index + 1}-call", lib, loop, HEAD, dest)

    for index in DT_RECORDS:
        end_dir = out / f"record-{index}-advance"
        if (end_dir / "C-v1/checks.json").exists():
            parent = end_dir
            continue
        if index == 52:
            parent = ordinary_batch(parent, out, lib, k, loop, 6, 51, DT_TUNABLE)
        elif index == 5:
            parent = advance(parent, out / f"record-{index}-call", lib, loop, HEAD, DT_TUNABLE)
        dt_dir = out / f"record-{index}-dt"
        dt_bound = bind_dt(k, dt_dir, index)
        dt_lib = dt.build(dt_dir)
        parent = advance(parent, dt_dir / "base", lib, dt_bound, DT_TUNABLE, LOOKUP)
        services = dt_bound[0], dt_bound[1], {}
        parent = advance(parent, dt_dir / "lookup", dt_lib, services, LOOKUP, AFTER_LOOKUP)
        parent = advance(parent, dt_dir / "key", lib, services, AFTER_LOOKUP, PROPERTY)
        parent = advance(parent, dt_dir / "property", dt_lib, services, PROPERTY, AFTER_PROPERTY)
        tail = dt_bound[0] | callback[0] | loop[0], dt_bound[1] | callback[1] | loop[1], {}
        parent = advance(parent, out / f"record-{index}-return", lib, tail, AFTER_PROPERTY, RETURN)
        parent = advance(parent, end_dir, lib, loop, RETURN, HEAD)

    parent = ordinary_batch(parent, out, lib, k, loop, 53, 57, SMR)
    smr_dir = out / "record-58-return"
    smr_dir.mkdir(exist_ok=True)
    smr = clock.bind(k, smr_dir, [(SMR, SMR + 56)], [(MICROS, 4), (TICKS, 8)],
                     ["osfmk/kern/smr.c:1986-2008", "osfmk/arm/rtclock.c:506-515"])
    parent = advance(parent, smr_dir, lib, smr, SMR, RETURN)
    advance(parent, out / "record-58-advance", lib, loop, RETURN, HEAD)


if __name__ == "__main__":
    main()
