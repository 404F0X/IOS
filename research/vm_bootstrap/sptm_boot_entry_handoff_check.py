"""Compose file-derived entry producer -> constructor ABI -> source GEXIT.

The producer's own states are the only predecessors. Selecting constructor
BL75D50 is an explicit ABI connection gap; continuous main is not claimed.
The output PC is read from the actually stored586F0, never installed by this
runner. Both actors retain their own memory, stack, keys and source journals.
"""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

import sptm_boot_entry_targets_check as entry
import sptm_boot_args_state_check as body
import sptm_boot_args_tail_check as tail
import sptm_boot_args_return_check as world
from vnode_reference_check import Bus, U, compressed, load, save

stacks, f = body.stacks, body.f
Q = body.Q


def store_input(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        assert load(path) == value, str(path)
    else:
        compressed(path, value)


def compare(out, status):
    target, own = load(out / "target.json.gz"), load(out / "C-v1/C.json.gz")
    assert not own["errors"], own["errors"]
    report = stacks.init.cpu.compare_state(target, own)
    for key in ("post_guard", "guarded_slots", "control_slots"):
        assert target[key] == own[key], key
    report.update(status=status, function_ABI=True, main_caller_connected=False,
                  original_prefix_words_reexecuted=0, native_boot_admission=False)
    save(out / "checks.json", report)
    return target, own, report


def constructor(parent, out):
    case = copy.deepcopy(load(parent / "input.json.gz"))
    case["helper_ranges"] += [list(row) for row in body.RANGES]
    case["constructor_after_entry_ABI"] = dict(
        predecessor="own actual750D8 store", selection="PC only to75D50 BL75E14",
        skipped_main_interval=["750DC", "75D50"], main_caller_connected=False)
    store_input(out / "input.json.gz", case)
    for own, path, input_path in (
        (False, out / "target.json.gz", out / "original-input-state.json.gz"),
        (True, out / "C-v1/C.json.gz", out / "C-v1/input-state.json.gz"),
    ):
        if path.exists():
            continue
        saved = body.select_ABI(case, load(parent / ("C-v1/C.json.gz" if own else "target.json.gz")))
        store_input(input_path, saved)
        result = body.reference(case, saved, out / "C-v1") if own else body.original(case, saved)
        compressed(path, result)
    target, own, report = compare(out, "PASS_ENTRY_CONSTRUCTOR_ABI")
    assert target["stop"] == f.base(case) + body.END
    assert entry.entry_global(case, target) == entry.entry_global(case, own)
    return report


def counter_tail(parent, out, counter):
    (out / "C-v1").mkdir(parents=True, exist_ok=True)
    case = copy.deepcopy(load(parent / "input.json.gz"))
    case["constructor_tail_ABI"] = dict(
        entry=tail.START, end=tail.END, counter=counter,
        counter_source="explicit external function-ABI input",
        native_counter_sample=False, main_caller_connected=False)
    store_input(out / "input.json.gz", case)
    state = C.POINTER(stacks.serial.State)
    fn = body.io.inventory.build(out / "C-v1", (
        "boot_args_state", "shared_export_relocated", "io_ranges",
        "debug_header", "physical_record_va")).vm_sptm_boot_args_tail_reference
    fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(tail.EntryTags),
                   C.POINTER(body.dispatch.prior.parse.Result), state]
    for own, path, input_path in (
        (False, out / "target.json.gz", out / "input-state.json.gz"),
        (True, out / "C-v1/C.json.gz", out / "C-v1/input-state.json.gz"),
    ):
        if path.exists():
            continue
        saved = load(parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
        store_input(input_path, saved)
        if own:
            initial = load(parent / "C-v1/input-state.json.gz")
            result = tail.reference(case, saved, tail.metadata(initial, saved), counter, fn)
        else:
            result = tail.original(case, saved, counter)
        compressed(path, result)
    target, own, report = compare(out, "PASS_ENTRY_CONSTRUCTOR_TAIL_ABI")
    assert own["result"]["returned"] and own["result"]["stop"] == f.base(case) + tail.END
    assert target["stop"] == f.base(case) + tail.END
    return report


def world_exit(parent, out):
    (out / "C-v1").mkdir(parents=True, exist_ok=True)
    case = copy.deepcopy(load(parent / "input.json.gz"))
    case["helper_ranges"] += [list(row) for row in world.RANGES]
    store_input(out / "input.json.gz", case)
    state = C.POINTER(stacks.serial.State)
    fn = body.io.inventory.build(out / "C-v1", ("boot_args_return",)).vm_sptm_boot_args_return_reference
    fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(U), world.World, C.c_void_p,
                   C.POINTER(body.dispatch.prior.parse.Result), state]
    for own, path, dest in (
        (False, out / "target.json.gz", out),
        (True, out / "C-v1/C.json.gz", out / "C-v1"),
    ):
        if path.exists():
            continue
        saved = load(parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
        store_input(dest / "input-state.json.gz", saved)
        result = world.actor(case, saved, own, dest, fn if own else None)
        helpers = result["source_return_state"]["actual_source_maintenance"]
        result.update(raw_fetch_records=len(result["fetches"]),
                      manual_helper_fetch_annotations=len(helpers),
                      retirement_count_origin="raw fetches minus maintenance binding annotations")
        if not own:
            result["instructions"] = len(result["fetches"]) - len(helpers)
        compressed(path, result)
    target, own, report = compare(out, "PASS_FILE_ENTRY_SOURCE_GEXIT_ABI")
    for key in ("source_return_state", "source_return_reconstruction"):
        assert target[key] == own[key], key
    before_t = load(parent / "target.json.gz")
    before_c = load(parent / "C-v1/C.json.gz")
    expected_t = entry.entry_global(case, before_t)
    expected_c = entry.entry_global(case, before_c)
    assert expected_t == expected_c and expected_t["value"] != 0
    expected = expected_t["value"]
    assert target["stop"] == own["result"]["stop"] == expected
    assert target["strict"] == own["strict"] == [[4, expected, expected, 0]]
    for saved, before in ((target, before_t), (own, before_c)):
        assert body.fields(case, saved)["bytes"] == body.fields(case, before)["bytes"]
        assert saved["standard_pauth_keys"] == before["standard_pauth_keys"]
        assert saved["software_cpu_bank_after"] == before["software_cpu_bank_after"]
        events = [row for row in saved["architecture_events"] if row["kind"] == "GEXIT"]
        assert len(events) == 1 and events[0]["completed"]
        assert events[0]["frame_out"]["pc"] == expected
        assert events[0]["source_after"]["post_guard"]["source"]["context"] == "XNU"
    report.update(expected_exit=hex(expected), producer_global=expected_t,
                  GEXIT=[row for row in target["architecture_events"] if row["kind"] == "GEXIT"],
                  constructor_caller_ABI_gap=True, XNU_entry_instructions_executed=0,
                  main_caller_connected=False)
    save(out / "checks.json", report)
    return report


def inspect_entry(exit_dir):
    """Read both retained exit mappings and bind their bytes to the input KC.

    This executes no guest or source prefix. The firmware file is the oracle
    for the newly produced target's backing, rather than the other actor.
    """
    case = load(exit_dir / "input.json.gz")
    image = case["plan"]["images"]["BootKC"]
    offset, size = image["entry"], 64
    extent = next(row for row in image["extents"]
                  if row["image_offset"] <= offset
                  and offset + size <= row["image_offset"] + row["length"])
    file_offset = extent["file_offset"] + offset - extent["image_offset"]
    with Path(image["path"]).open("rb") as stream:
        stream.seek(file_offset)
        expected = stream.read(size)
    assert len(expected) == size
    actors = []
    for name, path in (("original", "target.json.gz"), ("C", "C-v1/C.json.gz")):
        saved = load(exit_dir / path)
        pc = saved["result"]["stop"] if name == "C" else saved["stop"]
        reader = stacks.init.cpu.backing(case, saved)
        root = saved["software_cpu_bank_after"]["ttbr1_el1"]
        try:
            pa, walk = stacks.f.mmu.tables.walk(reader, root, pc)
            code = reader.read(pa, size)
        finally:
            reader.close()
        assert code == expected, (name, hex(pc), hex(pa), code.hex(), expected.hex())
        actors.append(dict(actor=name, pc=hex(pc), physical=hex(pa),
                           root=hex(root), walk=walk, bytes=code.hex()))
    assert actors[0]["pc"] == actors[1]["pc"]
    assert actors[0]["physical"] == actors[1]["physical"]
    pc = int(actors[0]["pc"], 0)
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    result = dict(status="PASS_GEXIT_OWNED_BOOTKC_ENTRY_BACKING", actors=actors,
                  firmware=image["path"], image_entry_offset=hex(offset),
                  file_offset=hex(file_offset), bytes_compared=size,
                  original_linked_entry=hex(image["vmin"] + offset),
                  instructions=[dict(pc=hex(i.address), bytes=i.bytes.hex(),
                                     assembly=i.mnemonic + " " + i.op_str)
                                for i in decoder.disasm(expected, pc)],
                  guest_instructions_executed=0, main_caller_connected=False)
    save(exit_dir / "entry-backing.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--counter", required=True, type=lambda value: int(value, 0))
    args = parser.parse_args()
    assert 0 <= args.counter <= f.M
    report = load(args.parent / "checks.json")
    assert report["status"] == "PASS_BOOT_ENTRY_TARGETS_PRODUCED", report["status"]
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    save(out / "experiment.json", dict(
        hypothesis="the actual file-derived586F0 store survives constructor and is consumed by source GEXIT",
        expected="new nonzero target matches both actor exit frames without installing PC/global",
        reject="computed entry passed as completed main publication, replaced keys/RAM/stack, native counter claim",
        constructor_ABI_gap=["750DC", "75D50"], continuous_main=False))
    reports = [constructor(args.parent, out / "constructor")]
    reports.append(counter_tail(out / "constructor", out / "tail", args.counter))
    reports.append(world_exit(out / "tail", out / "exit"))
    backing = inspect_entry(out / "exit")
    result = dict(status="PASS_ENTRY_TO_GEXIT_ABI_COMPOSITION", reports=reports,
                  parent=str(args.parent), exit=reports[-1]["expected_exit"],
                  new_instructions=sum(row["instructions"] for row in reports),
                  accesses=sum(row["accesses"] for row in reports),
                  main_caller_connected=False, native_counter_sample=False,
                  target_backing=backing["status"],
                  caller_ABI_gap=["750DC", "75D50"], XNU_entry_instructions_executed=0)
    save(out / "checks.json", result)
    print(result["status"], result["new_instructions"], result["accesses"], result["exit"], flush=True)


if __name__ == "__main__":
    main()
