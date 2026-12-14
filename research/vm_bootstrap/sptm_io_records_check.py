"""Continue the sorted J717AP I/O ranges on each retained software CPU."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import struct

import sptm_io_live_check as io
from sptm_entry_tables_check import walk
from vnode_reference_check import Bus, U, compressed, load, save

stacks, serial = io.stacks, io.stacks.serial
PARENT = io.OUT / "sort"
OUT = io.inventory.ROOT / "io-records"
START, END = io.RETURN, 0x8A3E0
PAGE = 0x4000
SKIO = 0x534B494F


def fixture(parent, out):
    case = load(parent / "input.json.gz")
    case["helper_ranges"] += [[START, END], [0x8ACD8, 0x8AD78], [0x883A0, 0x883D4]]
    case["context_scope"] = "J717AP defaults: sorted ranges to I/O records"
    assert case["barrier_image_base"] == io.f.base(case)
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    return case


def original(case, parent, out):
    path = out / "target.json.gz"
    if not path.exists():
        saved = load(parent / "target.json.gz")
        assert saved["stop"] == io.f.base(case) + START
        target = serial.original(case, saved, START, END, restore=stacks.restore)
        compressed(path, io.carry(saved, target, True))
        print("original", target["instructions"], len(target["accesses"]),
              hex(target["stop"]), target["strict"], flush=True)
    return load(path)


def reference(case, parent, out):
    path = out / "C.json.gz"
    if not path.exists():
        saved = load(parent / "C-v1/C.json.gz")
        assert saved["result"]["stop"] == io.f.base(case) + START
        units = ("io_records", "entry_slot_cpu_map", "boot_tables",
                 "boot_allocate", "page_permissions")
        fn = io.inventory.build(out, units).vm_sptm_io_records_reference
        state = C.POINTER(serial.State)
        result = serial.prior.Result
        fn.argtypes = [C.POINTER(Bus), U, U, state, U, C.POINTER(result), state]
        fn.restype = C.c_int
        own = serial.reference(case, saved, START, END, fn, restore=stacks.restore,
                               result_type=result)
        compressed(path, io.carry(saved, own, True))
        print("reference", own["result"], flush=True)
    return load(path)


def publication(case, saved, ranges):
    """Walk this actor's final tree without reading any of the I/O devices."""
    reader = stacks.init.cpu.backing(case, saved)
    root = saved["software_cpu_bank_after"]["ttbr1_el1"]
    base = io.f.base(case)

    def read(va, size):
        pa, _ = walk(reader, root, va)
        assert pa is not None and (pa % PAGE) + size <= PAGE
        return reader.read(pa, size)

    def number(offset, size):
        return int.from_bytes(read(base + offset, size), "little")

    try:
        table = number(0x594D0, 8)
        count = number(0x594C8, 4)
        page_end = number(0xA7E38, 4)
        va_end = number(0xA5408, 8)
        selected = [r for r in ranges if r[3] == SKIO or r[2] & 0x4000]
        pages = sum(size // PAGE for _, size, _, tag in selected if tag != SKIO)
        assert len(selected) == count
        index, va = page_end - pages, va_end - pages * PAGE
        initial_index, initial_va = index, va
        mapped, special = 0, 0
        for i, (address, size, _, tag) in enumerate(selected):
            row = table + 16 * i
            kind = read(row + 2, 1)[0]
            slot, pfn, length, flags = struct.unpack("<IIHB", read(row + 4, 11))
            assert (pfn * PAGE, length * PAGE, flags) == (address, size, 7), i
            if tag == SKIO:
                assert (kind, slot) == (0x36, 0xFFFFFFFF), i
                special += 1
                continue
            assert (kind, slot) == (0x1A, index), i
            for offset in range(0, size, PAGE):
                pa, path = walk(reader, root, va + offset)
                assert pa == address + offset and path[-1]["level"] == 3, (i, offset, pa)
            mapped += 1
            va += size
            index += length
        assert (index, va) == (page_end, va_end)
        return dict(records=count, table=hex(table), mapped=mapped, special=special,
                    skipped=len(ranges) - count, pages=pages,
                    page_start=initial_index, page_end=page_end,
                    first_va=hex(initial_va), end_va=hex(va_end))
    finally:
        reader.close()


def audit(case, parent, target, own):
    base = io.f.base(case)
    result = own["result"]
    assert not result["status"] and result["stop"] == base + END
    before = load(parent / "target.json.gz")
    addr, rows = io.range_table(case, before)
    assert (addr, rows) == io.range_table(case, target) == io.range_table(case, own)
    assert target["frame"]["q"] == before["frame"]["q"]
    for key in ("post_guard", "guarded_slots", "control_slots"):
        assert before[key] == target[key] == own[key]
    details = publication(case, target, rows)
    assert details == publication(case, own, rows)
    assert (details["mapped"], details["special"], details["skipped"]) == (70, 7, 11)
    assert result["mappings"] == result["commits"] == details["mapped"]
    assert result["reservations"] == details["pages"] == 269

    def values(pc):
        return [int.from_bytes(bytes.fromhex(data), "little")
                for _, site, _, _, data in target["accesses"] if site == base + pc]

    assert values(0x8A288) == list(range(1, details["records"] + 1))
    assert values(0x8A39C) == [row[0] for row in rows[1:]]
    assert values(0x882FC)[0] == int(details["first_va"], 16)
    assert values(0x8A274)[0] == details["page_start"]
    barriers = [e["pc"] - base for e in target["architecture_events"] if e["kind"] == 11]
    assert barriers == [0x88208, 0x8820C] * details["mapped"]
    return dict(details, adjacent_checks=len(rows) - 1, original_SIMD_unchanged=True,
                SIMD_comparison=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--reference-name", default="C-v1")
    parser.add_argument("--target-only", action="store_true")
    args = parser.parse_args()
    out = args.output
    co = out / args.reference_name
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved I/O records PASS")
        return
    case = fixture(args.parent, out)
    target = original(case, args.parent, out)
    if args.target_only:
        return
    own = reference(case, args.parent, co)
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    details = audit(case, args.parent, target, own)
    report.update(status="PASS", explicit_defaults_input_at_8A004=True,
                  original_prefix_words_reexecuted=0, **details)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], details, flush=True)


if __name__ == "__main__":
    main()
