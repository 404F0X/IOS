"""Register CPU6 lock attributes and groups on the running XNU startup stack."""

from __future__ import annotations

import struct

import pmap_bootstrap_startup_groups as groups
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_startup_timeout_check as timeouts
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, cpu, memory, phys

ATTR, GROUP, COMPACT = B + 0x872FEF0, B + 0x872FFA0, B + 0x7FFD990
DESCRIPTOR, COMPAT = B + 0xAB2C338, B + 0xABC58D4


def number(cells, address, size=8):
    return int.from_bytes(cpu.read(cells, address, size), "little")


def check_groups(rows, cells, own, report):
    array = number(cells, DESCRIPTOR)
    bitmap = number(cells, DESCRIPTOR + 0x60)
    addresses = [COMPAT]
    names = [b"Compatibility APIs"]
    flags = [number(cells, B + 0x79D1C48, 4)]
    attr_default = number(cells, B + 0x79D1CC0, 4)
    attributes = 0
    for index, (_, _, func, arg) in rows.items():
        if index == 251:
            continue
        target = number(cells, arg)
        if func & 0xFFFFFFFF == ATTR - B:
            add = number(cells, arg + 8, 4)
            clear = number(cells, arg + 12, 4)
            assert number(cells, target, 4) == (attr_default | add) & ~clear
            attributes += 1
        else:
            assert func & 0xFFFFFFFF == GROUP - B
            addresses.append(target)
            name = cpu.read(cells, arg + 8, 64)
            names.append(name[:name.index(0)])
            flags.append(flags[0] | number(cells, arg + 72, 4))
    total = len(addresses)
    assert total == len(set(addresses)) == 263 and attributes == 55
    assert struct.unpack("<II", cpu.read(cells, DESCRIPTOR + 0xDC, 8)) == (total, total)
    published = [(a, int.from_bytes(bytes.fromhex(data), "little"))
                 for mode, pc, a, n, data, _ in own["accesses"]
                 if mode == "w" and pc in (B + 0x7FFDB20, B + 0x872FF94)]
    expected = [(array + i * 8, group) for i, group in enumerate(addresses)]
    expected.insert(1, (array, 0))
    assert published == expected
    for index, (group, name, options) in enumerate(zip(addresses, names, flags)):
        assert number(cells, array + 8 * index) == (group if index else 0)
        assert number(cells, group, 4) == 1
        assert number(cells, group + 4, 4) == options | index
        assert cpu.read(cells, group + 24, len(name) + 1) == name + b"\0"
    # ID zero is still reserved even though the compatibility pointer was
    # cleared. All later IDs consume consecutive bits across five words.
    words = (total + 63) // 64
    assert number(cells, bitmap, words * 8) == (1 << (words * 64)) - (1 << total)
    report.update(lock_attrs=attributes, named_groups=total - 1, compact_count=total,
                  first_free=total, bitmap_words=words, last_bitmap=hex(number(cells, bitmap + 32)),
                  compact_array=hex(array), compat_reserved=True)


def run_groups(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    pair, rows = sequence.inputs(parent, timeouts.FIRST_LOCK, COMPACT, 251, 568)
    for c in pair:
        c["startup_callbacks"] = [GROUP, ATTR]
    words, decoded, cold = groups.bind(k, out, rows)
    sequence.fill_mutable(pair, cold, groups.MUTABLE_STORAGE)
    strings = out / "strings"
    strings.mkdir(exist_ok=True)
    sw, sd, _ = clock.bind(
        k, strings, [(B + 0x7FC68C0, B + 0x7FC6924), (B + 0x8125FCC, B + 0x8126044),
                     (B + 0x7FC0A50, B + 0x7FC0B2C)], [], ["osfmk/kern/lock_group.c:191-222"],
    )
    loop = out / "loop"
    loop.mkdir(exist_ok=True)
    lw, ld, _ = sequence.bind_loop(k, loop)
    target, own, report = sequence.run(out, lib, (words | sw | lw, decoded | sd | ld, cold), pair)
    cells = sequence.check_loop(pair[1], own, report, rows, COMPACT)
    check_groups(rows, cells, own, report)
    assert target["trace"].count(B + 0x7FFD9F0) == 263
    assert target["trace"].count(B + 0x7FFDAC4) == sum(i // 64 + 1 for i in range(263))
    sequence.finish(out, report)


def main():
    root, k = clock.arguments()
    out = root / "startup-locks"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    sources = [sequence.HERE / "pmap_bootstrap_dt.c", sequence.HERE / "pmap_bootstrap_startup_sequence.c"]
    lib = phys.build_library(co, extra_sources=sources)
    run_groups(k, root / "startup-timeouts/record-250", out / "records-251-568", lib)


if __name__ == "__main__":
    main()
