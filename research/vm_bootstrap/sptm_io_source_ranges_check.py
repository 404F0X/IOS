"""Continue the inherited source-tree I/O input from8A004 on each own CPU.

The first DT publication supplies bus attributes and optional lock-regs.
The second adds the selected devices, CPU topology and defaults.
It neither projects defaults nor replaces the tree or any parent RAM/state.
Only query/allocate/copy/sort and optional record publication execute here.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import ctypes as C
from pathlib import Path
import struct
import traceback

import sptm_io_live_check as io
import sptm_io_records_check as records
from sptm_io_defaults_input import _tree as parse_runtime_tree
from sptm_entry_tables_check import walk
from vnode_reference_check import Bus, U, compressed, load, save

ROOT = io.inventory.ROOT
PARENT = ROOT / "io-source-guarded/io-inventory"
OUT = ROOT / "io-source-ranges"
STAGES = tuple(row for row in io.STEPS if row[0] != "missing-defaults") + (
    ("records", records.START, records.END),)
META = ("post_guard", "guarded_slots", "control_slots", "source_pin",
        "control_initializers_admitted", "shared_software_register_model")


def actor_path(folder, own, reference_name="C-v1"):
    return Path(folder) / (f"{reference_name}/C.json.gz" if own else "target.json.gz")


def input_at(folder, case):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "input.json.gz"
    if not path.exists():
        compressed(path, case)
    assert load(path) == case, "changed input requires a new output directory: " + str(folder)


def static_subtrees(case, read, spans):
    """Compare declared static subtrees with this actor's live serialized bytes."""
    raw = bytes.fromhex(case["publication"]["tree_raw"])
    end, _, source, _ = parse_runtime_tree(lambda off, n: raw[off:off + n], len(raw))
    assert end == len(raw)
    inherited = {}
    for name in ("chosen/lock-regs", "arm-io/sart-ans", "arm-io/ans", "arm-io/sgx"):
        path = "/device-tree/" + name
        if path not in source:
            continue
        lo, hi = source[path]
        start, stop = spans[path]
        assert read(start, stop - start) == raw[lo:hi], path
        inherited[path] = dict(offset=start, bytes=stop - start)
    return inherited


def inherited_input(case, saved):
    """Read this actor's wrapper and existing ADT using only its own root/RAM."""
    reader = io.stacks.init.cpu.backing(case, saved)
    bank = saved["software_cpu_bank_after"]

    def routes(va, size):
        parts = []
        while size:
            count = min(size, 0x4000 - (va & 0x3FFF))
            root = bank["ttbr1_el1" if va >> 63 else "ttbr0_el1"]
            pa, path = walk(reader, root, va)
            assert pa is not None, ("unmapped inherited DT input", hex(va), count)
            parts.append(dict(virtual=va, physical=pa, bytes=count, path=path))
            va, size = va + count, size - count
        return parts

    def read(va, size):
        return b"".join(reader.read(p["physical"], p["bytes"]) for p in routes(va, size))

    try:
        global_va = io.f.base(case) + 0x589A0
        wrapper = int.from_bytes(read(global_va, 8), "little")
        assert wrapper, "missing inherited DT wrapper"
        tree, extent = struct.unpack("<QQ", read(wrapper, 16))
        assert tree and extent, "empty inherited DT wrapper"
        def read_tree(off, n):
            return read(tree + off, n)

        used, nodes, spans, changes = parse_runtime_tree(read_tree, extent)
        assert not changes
        raw = nodes["/device-tree/defaults"]["pmap-io-ranges"]
        assert len(raw) == 88 * 24
        rows = list(struct.iter_unpack("<QQII", raw))
        return dict(wrapper_global=global_va, wrapper=wrapper, tree=tree,
            static_subtrees=static_subtrees(case, read_tree, spans),
            extent=extent, used_bytes=used, pmap_io_ranges_bytes=len(raw),
            rows=[list(row) for row in rows], format="little-endian <QQII>",
            wrapper_global_paths=routes(global_va, 8), wrapper_paths=routes(wrapper, 16),
            tree_paths=routes(tree, used), source_actor_RAM_only=True,
            input_already_published=True, DT_publications=0, RAM_writes=0)
    finally:
        reader.close()


def inherit(saved, data, parent, name, receipt):
    for key in META:
        data[key] = copy.deepcopy(saved[key])
    data.update(actual_main=True, old_guest_prefix_words_executed=0,
        inherited_ADT=True, explicit_defaults_input_at_8A004=False,
        native_boot_admission=False, continuation_complete=not data["strict"],
        io_source_ranges_lineage=dict(parent=str(parent), scope=name,
            tree_input="inherited second DT with CPU topology and defaults",
            static_subtrees=receipt["static_subtrees"],
            defaults_projected_here=False, DT_publications=0,
            original_state_imported_into_C=False))
    return data


def fixture(previous, name):
    case = copy.deepcopy(previous)
    ranges = [*io.RANGES, *io.SORT_RANGES]
    if name == "records":
        ranges += [[records.START, records.END], [0x8ACD8, 0x8AD78], [0x883A0, 0x883D4]]
    for row in ranges:
        if list(row) not in case["helper_ranges"]:
            case["helper_ranges"].append(list(row))
    case["context_scope"] = "inherited five-property source-tree I/O continuation: " + name
    assert case["barrier_image_base"] == io.f.base(case)
    return case


def reference(case, saved, start, end, out):
    if start != records.START:
        return io.reference(case, saved, start, end, out)
    units = ("io_records", "entry_slot_cpu_map", "boot_tables", "boot_allocate", "page_permissions")
    fn = io.inventory.build(out, units).vm_sptm_io_records_reference
    state, result = C.POINTER(io.stacks.serial.State), io.stacks.serial.prior.Result
    fn.argtypes = [C.POINTER(Bus), U, U, state, U, C.POINTER(result), state]
    fn.restype = C.c_int
    return io.stacks.serial.reference(case, saved, start, end, fn,
        restore=io.stacks.restore, result_type=result)


def original(case, saved, start, end):
    if start == records.START:
        return io.stacks.serial.original(case, saved, start, end, restore=io.stacks.restore)
    return io.original(case, saved, start, end)


def audit(case, parent, name, target, own, inherited, parent_original):
    base, result, frame = io.f.base(case), own["result"], target["frame"]
    expected = [tuple(row) for row in inherited["rows"]]
    assert target["standard_pauth_keys"] == parent_original["standard_pauth_keys"]
    for key in META:
        assert target[key] == own[key] == parent_original[key], key
    # No tree/wrapper write is admitted at this continuation. All entropy and
    # earlier software-input bytes consequently remain their own producer's.
    protected = [(inherited["wrapper_global"], 8), (inherited["wrapper"], 16),
                 (inherited["tree"], inherited["extent"])]
    for mode, pc, address, width, _ in target["accesses"]:
        if mode == "w":
            assert all(address + width <= lo or lo + size <= address for lo, size in protected), hex(pc)
    if name in ("query", "copy"):
        pending = result["pending"]
        assert result["status"] == 4 and pending["target"] == result["stop"]
        assert pending["return_pc"] == frame["x"][30] == pending["pc"] + 4
        for i, value in enumerate(pending["arguments"]):
            if pending["defined_argument_mask"] >> i & 1:
                assert frame["x"][i] == value
    else:
        assert not result["status"]
    if name == "query":
        assert frame["x"][:3] == [2, 1, 2]
        counts = [int.from_bytes(bytes.fromhex(raw), "little")
            for mode, _, address, width, raw in target["accesses"]
            if mode == "w" and address == base + 0x59138 and width == 4]
        assert counts == list(range(len(expected) + 1))
        assert result["source_bytes"] == inherited["pmap_io_ranges_bytes"]
        return dict(rows=counts[-1], allocation_arguments=frame["x"][:3])
    if name == "allocate":
        assert result["returned"] and result["physical"] == frame["x"][0]
        assert any(row[1] == base + 0x87544 and row[4] == "02" for row in own["accesses"])
        return dict(physical=hex(result["physical"]))
    address, rows = io.range_table(case, target)
    assert (address, rows) == io.range_table(case, own)
    assert Counter(rows) == Counter(expected)
    if name == "copy":
        assert rows == expected and frame["x"][:3] == [address, len(rows), 24]
        assert (result["io_ranges"], result["io_count"]) == (address, len(rows))
        signature, = [event for event in own["architecture_events"] if event["kind"] == 21]
        assert (signature["operand"], signature["modifier"]) == (base + 0x86660, 0xE4FE)
        assert signature["value"] == frame["x"][3]
        return dict(table=hex(address), rows=len(rows), source="each own inherited ADT")
    if name == "sort":
        calls = [event for event in own["architecture_events"] if event["kind"] == 23]
        assert result["returned"] and len(calls) == result["comparisons"] > 0
        assert all(event["value"] == base + 0x86660 for event in calls)
        assert all(a[0] + a[1] <= b[0] for a, b in zip(rows, rows[1:]))
        return dict(table=hex(address), rows=len(rows), comparisons=len(calls),
            swaps=result["swaps"], all_records_conserved=True)
    return records.audit(case, parent, target, own)


def run(parent=PARENT, out=OUT, *, through="sort", targets_only=False,
        parent_reference_name="C-v1", reference_name="C-v1"):
    parent, out = Path(parent).resolve(), Path(out).resolve()
    assert parent != out
    needed = [parent / "input.json.gz", actor_path(parent, False)]
    if not targets_only:
        needed.append(actor_path(parent, True, parent_reference_name))
    missing = [str(path) for path in needed if not path.is_file()]
    if missing:
        raise FileNotFoundError("source I/O inventory parent not ready: " + "; ".join(missing))
    case = load(parent / "input.json.gz")
    base = io.f.base(case)
    out.mkdir(parents=True, exist_ok=True)
    receipts = {}
    for own in ((False,) if targets_only else (False, True)):
        saved = load(actor_path(parent, own, parent_reference_name))
        stop = saved["result"]["stop"] if own else saved["stop"]
        assert stop == base + io.QUERY and not saved["strict"]
        receipt = inherited_input(case, saved)
        receipts[own] = receipt
        save(out / ("inherited-input-C.json" if own else "inherited-input-original.json"), receipt)
    if not targets_only:
        assert receipts[False]["rows"] == receipts[True]["rows"]
        assert receipts[False]["static_subtrees"] == receipts[True]["static_subtrees"]
    save(out / "experiment.json", dict(parent=str(parent),
        hypothesis="own8A004 CPUs consume inherited88-row defaults through live allocation and sort",
        expected="own CPU/PAC/source bank, ordered accesses and full RAM agree",
        reject="unknown dependency or tree/state transplant",
        DT_publications=0, defaults_projected_here=False, old_guest_prefix_words_executed=0))
    previous, source_reference, reports = parent, parent_reference_name, []
    executed_words = 0
    for name, start, end in STAGES:
        folder = out / name
        co = folder / reference_name
        co.mkdir(parents=True, exist_ok=True)
        case = fixture(case, name)
        input_at(folder, case)
        try:
            tp = actor_path(folder, False)
            previous_original = load(actor_path(previous, False))
            if not tp.exists():
                assert previous_original["stop"] == base + start
                value = original(case, previous_original, start, end)
                compressed(tp, inherit(previous_original, value, previous, name, receipts[False]))
                executed_words += value["instructions"]
            target = load(tp)
            assert target["stop"] == base + end, (name, target["strict"])
            if not targets_only:
                cp = actor_path(folder, True, reference_name)
                if not cp.exists():
                    saved = load(actor_path(previous, True, source_reference))
                    assert saved["result"]["stop"] == base + start
                    value = reference(case, saved, start, end, co)
                    compressed(cp, inherit(saved, value, previous, name, receipts[True]))
                check_path = co / "checks.json"
                if check_path.exists():
                    report = load(check_path)
                    assert report["status"] == "PASS"
                else:
                    own = load(cp)
                    assert not own["errors"], own["errors"][:3]
                    report = io.stacks.init.cpu.compare_state(target, own)
                    details = audit(case, previous, name, target, own, receipts[False], previous_original)
                    report.update(status="PASS", scope=name, actual_main=True,
                        inherited_ADT=True, DT_publications=0, defaults_projected_here=False,
                        original_prefix_words_reexecuted=0, C_parent_producers_reexecuted=0,
                        SIMD_comparison=False,
                        original_SIMD_changed=[i for i in range(32)
                            if target["frame"]["q"][i * 32:(i + 1) * 32] !=
                            previous_original["frame"]["q"][i * 32:(i + 1) * 32]])
                    report.update(details)
                    save(check_path, report)
                reports.append(report)
            print(dict(scope=name, words=target["instructions"], accesses=len(target["accesses"]),
                stop=hex(target["stop"]), compared=not targets_only), flush=True)
        except Exception:
            save(folder / "failure.json", dict(scope=name, parent=str(previous),
                traceback=traceback.format_exc(), target_checkpoint_preserved=tp.is_file()))
            raise
        previous, source_reference = folder, reference_name
        if name == through:
            break
    summary = dict(status="TARGETS_SAVED" if targets_only else "PASS_SPTM_IO_SOURCE_RANGES",
        static_subtrees=receipts[False]["static_subtrees"],
        through=through, reports=reports, final_directory=str(previous), stop=hex(target["stop"]),
        original_words=sum(load(out / name / "target.json.gz")["instructions"]
            for name, _, _ in STAGES[:[row[0] for row in STAGES].index(through) + 1]),
        original_prefix_words_reexecuted=0, DT_publications=0, defaults_projected_here=False,
        original_words_executed_this_invocation=executed_words,
        next_interface=dict(parent=str(previous), case=str(previous / "input.json.gz"),
            original=str(actor_path(previous, False)),
            independent_C=str(actor_path(previous, True, reference_name))))
    save(out / ("targets.json" if targets_only else "checks.json"), summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--through", choices=[row[0] for row in STAGES], default="sort")
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--parent-reference-name", default="C-v1")
    parser.add_argument("--reference-name", default="C-v1")
    args = parser.parse_args()
    run(args.parent, args.output, through=args.through, targets_only=args.targets_only,
        parent_reference_name=args.parent_reference_name, reference_name=args.reference_name)


if __name__ == "__main__":
    main()
