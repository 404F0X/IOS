"""Bind the compact-table locks and the following static lock declarations."""

from __future__ import annotations

import struct
from collections import Counter

import pmap_bootstrap_startup_dispatch_check as dispatch
import pmap_bootstrap_startup_groups_check as groups
import pmap_bootstrap_startup_lock_tail as tail
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, cpu, load, memory, phys, save, section
from pmap_bootstrap_startup_groups_check import COMPACT, number

MUTEX, RW, SPIN = B + 0x8730360, B + 0x87303B4, B + 0x873043C
SIMPLE, TICKET = B + 0x8730490, B + 0x87304B0
SINGLE, ARRAYS, MASTER = B + 0x873169C, B + 0x87334AC, B + 0x805098C
FINISH, ARM_RETURN = B + 0x8730D00, B + 0x814FAB4
COMPACT_GROUP = B + 0xAB3FD3C
DEFAULT_ATTR = B + 0x79D1CC0
FIELDS = {MUTEX: 2, RW: 3, SPIN: 2, SIMPLE: 1, TICKET: 1}


def bind_locks(k, out, rows, pair):
    spans = [(COMPACT, B + 0x7FFD9F0), (MUTEX, B + 0x87304C8)]
    words, decoded, cold = clock.bind(
        k, out, spans, [(B + 0x700DA10, 8), (B + 0x700D958, 8)],
        ["osfmk/kern/compact_id.c:82-86", "osfmk/kern/locks.c:3295-3330"],
    )
    declarations, mutable = [], []
    for index, (sub, rank, func, arg) in rows.items():
        callback = B + (func & 0xFFFFFFFF)
        assert sub == 3
        if callback == COMPACT:
            assert rank == 2
            target = arg + 0xC0
            item = dict(group=COMPACT_GROUP)
        else:
            assert rank == 3
            raw, proof = section(k, arg, 8 * FIELDS[callback])
            pointers = [sequence.pointer(raw, i) if any(raw[i:i+8]) else 0
                        for i in range(0, len(raw), 8)]
            for offset, pointer in enumerate(pointers):
                clock.add_storage(cold, dict(enumerate(struct.pack("<Q", pointer), arg + 8 * offset)))
            target = pointers[0]
            item = dict(source=proof, raw=raw.hex(), group=pointers[1] if len(pointers) >= 2 else 0)
            if callback == RW:
                item["attr"] = pointers[2] or DEFAULT_ATTR
        data, source = section(k, target, 16)
        assert data == bytes(16)
        clock.add_storage(cold, dict(enumerate(data, target)))
        mutable.append((target, 16))
        declarations.append(dict(record=index, callback=callback, arg=arg, target=target,
                                 initial=data.hex(), storage=source, **item))
    assert len(set(mutable)) == len(rows)
    sequence.fill_mutable(pair, cold, mutable)
    save(out / "lock-specs.json", declarations)
    loop = out / "loop"
    loop.mkdir(exist_ok=True)
    lw, ld, _ = sequence.bind_loop(k, loop)
    return (words | lw, decoded | ld, cold), declarations


def check_lock_data(before, cells, declarations, report):
    counts = Counter()
    kinds = Counter()
    for item in declarations:
        kind, group = item["callback"], item["group"]
        kinds[kind] += 1
        if group:
            group_id = number(before, group + 4, 4)
            assert 1 <= group_id <= 262
            assert number(before, number(before, groups.DESCRIPTOR) + 8 * group_id) == group
        if kind in (COMPACT, MUTEX):
            expected = struct.pack("<IIQ", 0x22000000, group_id, 0)
            counts[group + 16] += 1
        elif kind == RW:
            flags = 0x42 ^ ((number(before, item["attr"], 4) >> 15) & 2)
            expected = cpu.read(cells, B + 0x700DA10, 8) + struct.pack("<HHI", 0, flags, 0)
            counts[group + 20] += 1
        elif kind == SIMPLE:
            expected = cpu.read(cells, B + 0x700D958, 8) + struct.pack("<Q", 0x144)
        else:
            assert kind in (SPIN, TICKET)
            expected = struct.pack("<QQ", 0, 0x11)
            if group:
                counts[group + 8] += 1
        assert cpu.read(cells, item["target"], 16) == expected, item["record"]
    for slot, count in counts.items():
        assert number(cells, slot, 4) == number(before, slot, 4) + count
    assert kinds == {COMPACT: 3, MUTEX: 152, RW: 38, SPIN: 31, SIMPLE: 4, TICKET: 10}
    report.update(compact_table_mutexes=kinds[COMPACT], mutexes=kinds[MUTEX], rw_locks=kinds[RW],
                  spin_locks=kinds[SPIN], simple_locks=kinds[SIMPLE], ticket_locks=kinds[TICKET],
                  counter_updates=sum(counts.values()), counter_slots=len(counts))


def run_locks(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    pair, rows = sequence.inputs(parent, COMPACT, SINGLE, 569, 806)
    for c in pair:
        c["startup_callbacks"] = [COMPACT, *FIELDS]
    bound, declarations = bind_locks(k, out, rows, pair)
    target, own, report = sequence.run(out, lib, bound, pair)
    cells = sequence.check_loop(pair[1], own, report, rows, SINGLE)
    check_lock_data(memory(pair[1]["blocks"]), cells, declarations, report)
    assert report["counter_updates"] == sum(
        target["trace"].count(B + off) for off in (0x7FFD9B8, 0x8730388, 0x8730410, 0x8730464)
    )
    sequence.finish(out, report)


def run_tail(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    pair, rows = sequence.inputs(parent, SINGLE, FINISH, 807, 810)
    for c in pair:
        c["startup_callbacks"] = [SINGLE, ARRAYS, MASTER]
    words, decoded, cold = tail.bind(k, out, rows)
    sequence.fill_mutable(pair, cold, tail.MUTABLE_STORAGE)
    loop = out / "loop"
    loop.mkdir(exist_ok=True)
    lw, ld, _ = sequence.bind_loop(k, loop)
    target, own, report = sequence.run(out, lib, (words | lw, decoded | ld, cold), pair)
    cells = sequence.check_loop(pair[1], own, report, rows, None)
    before = memory(pair[1]["blocks"])
    group, hash_group = B + 0xAB4078C, B + 0xAB40944
    group_id = number(before, group + 4, 4)
    assert cpu.read(cells, B + 0xAB9A748, 16) == struct.pack("<IIQ", 0x22000000, group_id, 0)
    assert number(cells, group + 16, 4) == number(before, group + 16, 4) + 1
    sizes = []
    for index in (808, 809):
        spec = rows[index][3]
        count = number(cells, spec, 4)
        table = number(cells, spec + 8)
        for i in range(count):
            node = table + 32 * i
            assert cpu.read(cells, node, 32) == struct.pack("<4Q", node, node, 0, 0x11)
        sizes.append(count)
    assert sizes == [512, 64] and target["trace"].count(B + 0x8733510) == sum(sizes)
    assert number(cells, hash_group + 8, 4) == number(before, hash_group + 8, 4) + sum(sizes)
    master = rows[810][3]
    state = master + (0xAB48100 - 0xAB4C028)
    assert master == B + 0xAB4C028 and number(cells, state + 8) == master
    assert struct.unpack("<II", cpu.read(cells, state + 0x10, 8)) == (9, 0x144)
    assert number(cells, state + 0x28, 1) == 1
    assert struct.unpack("<3Q", cpu.read(cells, state + 0x50, 24)) == (state + 0x48,) * 3
    assert number(cells, state + 0x78) == state + 0x70
    assert B + 0x8050A14 not in target["trace"]
    report.update(hash_bucket_counts=sizes, workload_group_id=group_id,
                  master_argument=hex(master), master_state=hex(state), completed_records=810)
    sequence.finish(out, report)


def return_to_arm_init(k, root, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    pair, rows = sequence.inputs(parent, FINISH, ARM_RETURN, 811, 811)
    assert rows[811][0] == 4
    for c in pair:
        c["component_scope"] = "kernel_startup_initialize_upto(LOCKS) return to arm_init"
    bound = clock.bind(
        k, out, [(FINISH, B + 0x8730D20), (B + 0x805340C, B + 0x80534B0)], [],
        ["osfmk/kern/startup.c:397-421", "osfmk/arm64/sptm/arm_init_sptm.c:719"],
    )
    target, own, report = sequence.run(out, lib, bound, pair)
    previous = memory(pair[1]["blocks"])
    cells = memory(own["blocks"])
    cursor = number(cells, dispatch.CURSOR)
    assert cursor == number(previous, dispatch.CURSOR) == dispatch.TABLE + 810 * 24
    assert number(previous, dispatch.PHASE, 4) == 2 and number(cells, dispatch.PHASE, 4) == 3
    assert number(cells, dispatch.LOGGED, 4) == 3 and number(cells, dispatch.early.INDEX, 4) == 4
    assert cpu.read(cells, dispatch.early.RECORD, 256) == cpu.read(previous, dispatch.early.RECORD, 256)
    assert target["trace"][-1] == B + 0x8730D1C and dispatch.CALL not in target["trace"]
    # Match each actor against its own caller from before the first qsort.
    c_caller = load(root / "startup-sort/C-v1/own-input.json.gz")
    target_caller = load(root / "startup-sort/input.json.gz")
    for caller, frame in ((c_caller, own["state"]["cpu"]), (target_caller, target["frame"])):
        assert frame["sp"] == caller["sp"] and frame["x"][19:30] == caller["registers"][19:30]
    assert own["state"]["origin"][19:30] == c_caller["origin"][19:30]
    report.update(completed_records=810, startup_phase=3, cursor=hex(cursor), next_subsystem=4,
                  arm_init_return=hex(ARM_RETURN), restored_callee_saved=True)
    sequence.finish(out, report)


def main():
    root, k = clock.arguments()
    out = root / "startup-locks"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    sources = [sequence.HERE / "pmap_bootstrap_dt.c", sequence.HERE / "pmap_bootstrap_startup_sequence.c"]
    lib = phys.build_library(co, extra_sources=sources)
    run_locks(k, out / "records-251-568", out / "records-569-806", lib)
    run_tail(k, out / "records-569-806", out / "records-807-810", lib)
    return_to_arm_init(k, root, out / "records-807-810", out / "arm-init-return", lib)


if __name__ == "__main__":
    main()
