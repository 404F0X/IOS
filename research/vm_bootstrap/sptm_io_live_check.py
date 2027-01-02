"""Execute the two 8A004 input paths and the 88-row I/O table on live roots."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
from pathlib import Path
import struct

import sptm_io_inventory_check as inventory
from sptm_io_defaults_input import project
from sptm_boot_allocate_relocated_check import Result as AllocResult
from sptm_io_ranges_check import Result as RangeResult
from sptm_qsort_large_relocated_check import RANGES as SORT_RANGES
from sptm_qsort_relocated_check import Result as SortResult
from vnode_reference_check import Bus, Invoke, U, compressed, load, save

stacks = inventory.stacks
f, A = stacks.f, stacks.A
TEMPLATE = Path(__file__).resolve().parents[3] / "recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload"
OUT = inventory.ROOT / "io-ranges"
QUERY, ALLOC, COPY, SORT, RETURN, DIAG = 0x8A004, 0x87334, 0x8A0F8, 0x6D014, 0x8A234, 0x94A84
RANGES = [[QUERY, RETURN], [0x72440, 0x72844], [0x6BE10, 0x6BEF8], [0x6DC94, 0x6DC9C],
          [0x8AC68, 0x8ACD8], [0x8ADF8, 0x8AE04], [0x8AF2C, 0x8AF44],
          [0x8AF70, 0x8AFA4], [0x86660, 0x86694]]
STEPS = (("missing-defaults", QUERY, DIAG), ("query", QUERY, ALLOC),
         ("allocate", ALLOC, COPY), ("copy", COPY, SORT), ("sort", SORT, RETURN))
AUTH = {"pacibsp": 17, "retab": 18, "pacia": 21, "blraa": 23}


def carry(saved, data, projected):
    for name in ("post_guard", "guarded_slots", "control_slots", "source_pin",
                 "control_initializers_admitted", "shared_software_register_model"):
        data[name] = saved[name]
    data.update(actual_main=True, old_guest_prefix_words_executed=0, native_boot_admission=False,
                explicit_defaults_input_at_8A004=projected, inherited_ADT=not projected)
    if projected:
        data["io_defaults_input"] = saved["io_defaults_input"]
    return data


def auth_event(d, pc, kind, operand, modifier):
    if kind in (17, 18):
        value = d.cpu.reg_read(f.rid(30) if kind == 17 else A.UC_ARM64_REG_PC)
    elif kind == 21:
        value = d.cpu.reg_read(f.rid(16))
    else:
        value = d.cpu.reg_read(A.UC_ARM64_REG_PC)
        assert d.cpu.reg_read(f.rid(30)) == pc + 4
    event = stacks.dt.event(d, pc, kind, operand, modifier, value)
    if kind == 23:
        event["return_pc"] = pc + 4
    return event


def original(case, saved, start, end, *, register_read=None):
    if start == ALLOC:
        return stacks.original(case, saved, start, end)
    d = stacks.restore(case, saved, start)
    cpu, base = d.cpu, f.base(case)
    rows, paths, events = [], [], []
    stacks.live.track_memory(d, rows, paths)
    try:
        while (pc := cpu.reg_read(A.UC_ARM64_REG_PC)) != base + end:
            assert pc in d.main_words and len(d.pac_fetches) < 250000, hex(pc - base)
            assert pc - base not in (DIAG, 0x79418, 0x8D558, 0x8A3E0), hex(pc - base)
            op, args = d.main_decoded[pc]
            if op == "mrs" and register_read is not None:
                word = int.from_bytes(d.main_words[pc], "little")
                events.append(register_read(d, pc, word))
                continue
            if op in AUTH:
                first = 30 if op in ("pacibsp", "retab") else int(args.split(",")[0][1:])
                operand = cpu.reg_read(f.rid(first))
                modifier = cpu.reg_read(A.UC_ARM64_REG_SP if first == 30 else f.rid(17))
            cpu.emu_start(pc, 0, count=1)
            if op in AUTH:
                events.append(auth_event(d, pc, AUTH[op], operand, modifier))
        frame = stacks.live.cpu_frame(cpu)
        data = stacks.snapshot(d, saved, rows, paths, events, frame["nzcv"])
        status = 4 if start in (QUERY, COPY) or end == DIAG else 0
        data.update(frame=frame, status=status, instructions=len(d.pac_fetches), stop=pc,
                    strict=[[4, pc, pc, 0]] if status else [])
        return data
    finally:
        d.main_reader.close()


def input_for(case, parent, out, template, own, projected, reference_name="C-v1",
              source_name="C-v1"):
    filename = f"{source_name}/C.json.gz" if own else "target.json.gz"
    saved = load(parent / filename)
    if projected:
        branch = out / (reference_name if own else "original")
        branch.mkdir(exist_ok=True, parents=True)
        if not (branch / "projected.json.gz").exists():
            saved, info = project(case, saved, template, "C" if own else "original")
            assert info["pmap_io_ranges_rows"] == 88
            save(branch / "projection.json", info)
            compressed(branch / "projected.json.gz", saved)
        return load(branch / "projected.json.gz")
    return saved


def fixture(parent, out, name):
    case = load(parent / "input.json.gz")
    if name in ("missing-defaults", "query"):
        case["helper_ranges"] += [*RANGES, *SORT_RANGES]
    case["context_scope"] = "live I/O " + name
    case["defaults_at_8A004"] = name != "missing-defaults"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    return case


def pointer_action(d, pc, kind, operand, modifier):
    word = int.from_bytes(d.main_words[pc], "little")
    if kind == 21:
        assert pc - f.base(d.c) in (0x8A224, 0x8D9A8, 0x8DA44) and word == 0xDAC10230
        first = 16
    else:
        assert kind == 23 and word in (0xD73F0911, 0xD73F0AD1, 0xD73F0A91)
        first = (word >> 5) & 31
    d.cpu.reg_write(f.rid(first), operand)
    d.cpu.reg_write(f.rid(17), modifier)
    d.cpu.emu_start(pc, 0, count=1)
    return auth_event(d, pc, kind, operand, modifier)


def reference(case, saved, start, end, out):
    ptr = C.POINTER
    state, bus = ptr(stacks.serial.State), ptr(Bus)
    if start == ALLOC:
        fn = inventory.build(out, inventory.UNITS).vm_sptm_cpu_page_allocate
        fn.argtypes = [bus, U, state, ptr(AllocResult), state]
        result_type = AllocResult

        def call(b, base, pc, initial, boundary, result, final):
            return fn(b, base, initial, result, final)

    elif start == SORT:
        lib = inventory.build(out, ("qsort", "qsort_median", "qsort_large"))
        fn = lib.vm_sptm_qsort_large_state_at_reference
        fn.argtypes = [bus, U, U, state, U, C.c_uint, Invoke, C.c_void_p, ptr(SortResult), state]
        result_type = SortResult

        def call(b, base, pc, initial, boundary, result, final):
            return fn(b, base, pc, initial, boundary, 8, Invoke(), None, result, final)

    else:
        fn = inventory.build(out, ("io_ranges", "debug_header")).vm_sptm_io_ranges_state_at_reference
        fn.argtypes = [bus, U, U, state, ptr(RangeResult), state]
        result_type = RangeResult

        def call(b, base, pc, initial, boundary, result, final):
            return fn(b, base, pc, initial, result, final)

    return stacks.reference(case, saved, start, end, call, result_type=result_type,
                            pointer_action=pointer_action)


def range_table(case, saved):
    """Read the published table via each actor's own translation root."""
    from sptm_entry_tables_check import walk

    reader = stacks.init.cpu.backing(case, saved)
    root = saved["software_cpu_bank_after"]["ttbr1_el1"]

    def read(va, size):
        pa, _ = walk(reader, root, va)
        assert pa is not None and size <= 0x4000 - (pa & 0x3FFF)
        return reader.read(pa, size)

    try:
        base = f.base(case)
        count = int.from_bytes(read(base + 0x59138, 4), "little")
        address = int.from_bytes(read(base + 0x59130, 8), "little")
        assert count == 88 and address and address % 0x4000 == 0
        return address, list(struct.iter_unpack("<QQII", read(address, count * 24)))
    finally:
        reader.close()


def audit(case, target, own, start, end, template):
    r, frame, base = own["result"], target["frame"], f.base(case)
    assert r["stop"] == base + end
    if start in (QUERY, COPY):
        pending = r["pending"]
        assert r["status"] == 4 and pending["target"] == base + end
        assert pending["return_pc"] == frame["x"][30] == pending["pc"] + 4
        for i, value in enumerate(pending["arguments"]):
            if pending["defined_argument_mask"] >> i & 1:
                assert frame["x"][i] == value
    if end == DIAG:
        assert frame["x"][0] == base + 0xC617 and r["pending"]["pc"] == base + 0x8AE00
        return dict(outcome="missing /defaults diagnostic", diagnostic=hex(frame["x"][0]))
    if end == ALLOC:
        assert frame["x"][:3] == [2, 1, 2]
        counts = [int.from_bytes(bytes.fromhex(raw), "little")
                  for mode, pc, va, width, raw in target["accesses"]
                  if mode == "w" and va == base + 0x59138 and width == 4]
        assert counts == list(range(89))
        return dict(outcome="verified range count and real allocation arguments", rows=counts[-1])
    if start == ALLOC:
        assert r["returned"] and r["physical"] == frame["x"][0]
        assert any(row[1] == base + 0x87544 and row[4] == "02" for row in own["accesses"])
        return dict(outcome="allocated I/O page", physical=hex(r["physical"]))
    from research.sptm_startup_memory.device_tree import project_template
    _, _, nodes = project_template(template.read_bytes())
    firmware = list(struct.iter_unpack("<QQII", nodes["/device-tree/defaults"]["pmap-io-ranges"]))
    addr, rows = range_table(case, own)
    assert (addr, rows) == range_table(case, target)
    assert Counter(rows) == Counter(firmware)
    if start == COPY:
        assert rows == firmware and frame["x"][:3] == [addr, len(rows), 24]
        assert r["io_count"] == len(rows) and r["io_ranges"] == addr
        signature, = [e for e in own["architecture_events"] if e["kind"] == 21]
        assert signature["operand"] == base + 0x86660 and signature["modifier"] == 0xE4FE
        assert signature["value"] == frame["x"][3]
        return dict(outcome="copied and published", table=hex(addr), rows=len(rows))
    calls = [e for e in own["architecture_events"] if e["kind"] == 23]
    assert r["returned"] and len(calls) == r["comparisons"] > 0
    assert all(e["value"] == base + 0x86660 for e in calls)
    assert all(a[0] + a[1] <= b[0] for a, b in zip(rows, rows[1:]))
    return dict(outcome="sorted I/O ranges", table=hex(addr), rows=len(rows),
                all_records_conserved=True, comparisons=len(calls), swaps=r["swaps"])


def check_stage(case, parent, out, co, name, start, end, args):
    cp = co / "C.json.gz"
    if not cp.exists():
        saved = input_for(case, parent, out, args.template, True, name == "query",
                          args.reference_name, "C-v1" if start == QUERY else args.reference_name)
        own = reference(case, saved, start, end, co)
        compressed(cp, carry(saved, own, end != DIAG))
    target, own = load(out / "target.json.gz"), load(cp)
    assert not own["errors"], own["errors"][:3]
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"]
    details = audit(case, target, own, start, end, args.template)
    report.update(status="PASS", actual_main=True, explicit_defaults_input_at_8A004=end != DIAG,
                  old_guest_prefix_words_executed=0, SIMD_comparison=False, **details)
    save(co / "checks.json", report)
    print("matched", name, report["instructions"], report["accesses"], report["mutable_bytes"],
          details, flush=True)


def run(args):
    parent = args.parent
    for name, start, end in STEPS:
        out = args.output / name
        co = out / args.reference_name
        co.mkdir(parents=True, exist_ok=True)
        if (co / "checks.json").exists():
            if end != DIAG:
                parent = out
            continue
        case = fixture(parent, out, name)
        tp = out / "target.json.gz"
        if not tp.exists():
            saved = input_for(case, parent, out, args.template, False, name == "query")
            target = original(case, saved, start, end)
            compressed(tp, carry(saved, target, end != DIAG))
            print("original", name, target["instructions"], len(target["accesses"]),
                  hex(target["stop"]), flush=True)
        if not args.targets_only:
            check_stage(case, parent, out, co, name, start, end, args)
        if end != DIAG:
            parent = out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=inventory.OUT)
    parser.add_argument("--template", type=Path, default=TEMPLATE)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--reference-name", default="C-v1")
    parser.add_argument("--targets-only", action="store_true")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
