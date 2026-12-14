"""Continue the new I/O-source layout's own88A78 recipients through89094.

Only this input branch's saved original/C RAM and CPU are admitted. Old
table journals may supply complete ordered-read/fetch proofs; changed
segments execute from the current original recipient. The independent C
always recomputes inventory, reserve and commit from its own new parent.
"""
from __future__ import annotations

import argparse
import copy
import inspect
import os
from pathlib import Path
import traceback
from types import SimpleNamespace

import sptm_entry_slot_tables_check as entry
import sptm_entry_slot_replay as replay
import sptm_entry_slot_reference as reference
import sptm_entry_slot_compare as compare
from vnode_reference_check import compressed, load, save

Q, commit, inventory, tables = entry.Q, entry.commit, entry.inventory, entry.tables
PARENT = Q / "sptm-entry-slot-cpu/io-source-layout"
OUTPUT = Q / "sptm-entry-slot-cpu/io-source-tables"
PRODUCER = Q / "sptm-entry-slot-cpu/io-source-tree/analysis-tree-original.json"


class OwnInspect:
    """Use this original's retained entry backend, then let old runners wrap it."""

    @staticmethod
    def getsource(function):
        text = inspect.getsource(function)
        if function is commit.fixups.original:
            marker = "pp=load(Q/'sptm-entry-pauth/cold-source-ready-target.json.gz')['frame']"
            assert text.count(marker) == 1
            text = text.replace(marker, "pp=parent['entry_backend_frame']")
        return text


def specialize(function, replacements=(), **bindings):
    """Give an existing runner explicit inputs in a private module namespace.

    The known source fragments are checked before replacement. No shared
    module constants or source files are changed by these specializations.
    """
    text = inspect.getsource(function)
    for before, after in replacements:
        assert text.count(before) == 1, (function.__name__, before)
        text = text.replace(before, after)
    namespace = dict(function.__globals__, **bindings)
    exec(compile(text, __file__ + ":" + function.__name__, "exec"), namespace)
    return namespace[function.__name__]


def fixture(parent):
    case = copy.deepcopy(load(parent / "input.json.gz"))
    # Import only existing code spans and explicit software-domain policies.
    # The new parent's raw tree/plan/helper blocks and every RAM byte remain
    # its own. DRAM extent is derived by declare_dram from its own AVAILABLE.
    profile = entry.fixture()
    for key in ("software_dram_initial_resource", "leaf_commit_barrier_domain",
                "barrier_image_base", "tables_continuation", "commit_continuation"):
        case[key] = copy.deepcopy(profile[key])
    ranges = case["helper_ranges"]
    ranges.extend(span for span in profile["helper_ranges"] if span not in ranges)
    case["helper_abi"]["ret"] = commit.fixups.base(case) + 0x89094
    case["commit_continuation"].update(
        original_prefix="own new I/O-source88A78 layout, inventory and reserve",
        C_prefix="own saved new I/O-source C88A78, own inventory and reserve")
    case["tables_continuation"]["barriers"] = (
        "existing explicit single-PE synchronous Normal-RAM leaf commit domain")
    case["name"] = "io-source-physical-entry-tables"
    case["io_source_tables_parent"] = str(parent)
    return case


def saved_recipient(path, base):
    """Extract this new independent-C88A78 snapshot and its own architecture."""
    root = load(path)
    node, candidates, architecture = root, [], None
    while isinstance(node, dict):
        bank = node.get("architecture", {})
        if architecture is None and {"PSTATE", "registers"} <= bank.keys():
            architecture = bank
        result = node.get("result", {})
        if (result.get("status") == 0 and result.get("stop") == base + 0x88A78
                and all(key in node for key in
                        ("final_state", "overlays", "standard_pauth_keys"))):
            candidates.append(node)
        node = node.get("continuation")
    assert architecture is not None and candidates, str(path)
    own = candidates[-1]
    return dict(result=copy.deepcopy(own["result"]),
                final_state=copy.deepcopy(own["final_state"]),
                overlays=copy.deepcopy(own["overlays"]),
                standard_pauth_keys=copy.deepcopy(own["standard_pauth_keys"]),
                architecture=copy.deepcopy(architecture), source=str(path),
                original_state_imported=False)


def original_context(path):
    """Own original architectural context; RAM always comes from new state."""
    context = load(path)
    assert {"PSTATE", "registers"} <= context["architecture"].keys(), str(path)
    assert "PSTATE" in context["frame"], str(path)
    assert "entry_backend_frame" in context, str(path)

    def parent(state):
        return inventory.top.after(context, state)

    return parent


def run_inventory(case, out, target_path, parent):
    own_inventory = SimpleNamespace(**vars(inventory))
    own_inventory.original = specialize(inventory.original, inspect=OwnInspect)
    run = specialize(entry.run_inventory, (
        ("load(LAYOUT / 'layout-target.json.gz')", "load(target_path)"),),
        target_path=target_path, original_parent=parent, inventory=own_inventory)
    run(case, out)


def original_tables(case, out, parent, journal_roots):
    own_tables = SimpleNamespace(**vars(tables))
    own_tables.original_segment = specialize(tables.original_segment, inspect=OwnInspect)
    own_commit = SimpleNamespace(**vars(commit))
    own_commit.original_segment = specialize(commit.original_segment, inspect=OwnInspect)
    advance = specialize(replay.advance, (
        ("base = Q / ('sptm-main-source-' + phase)", "base = journal_roots[phase]"),),
        original_parent=parent, journal_roots=journal_roots,
        tables=own_tables, commit=own_commit)
    state = load(out / "inventory-checkpoint.json.gz")
    counters = dict(public_accesses=0, public_writes=0, order_epoch=0, fetch_epoch=0)
    for phase in ("tables", "commit"):
        state, counters = advance(case, out, phase, state, counters)
        compressed(out / (phase + "-checkpoint.json.gz"), state)
        print(phase, hex(state["stop"]), counters, flush=True)
    compressed(out / "target.json.gz", state)
    assert not state["status"] and not state["strict"] and not state["pending"]
    assert state["stop"] == commit.fixups.base(case) + 0x89094


def independent(case, out, co, source_path):
    path = co / "C.json.gz"
    if path.exists():
        return
    # The established wrapper resumes only its supplied saved C recipient.
    # Its inventory freeze and stream flushing retain partial new results.
    run = specialize(reference.reference,
                     saved_recipient=lambda path: saved_recipient(path, commit.fixups.base(case)))
    compressed(path, run(case, source_path, co))


def own_producer(path):
    data = load(path)
    producer = data.get("producer", data)
    assert "memory_map" in producer and "top" in producer, str(path)
    return producer


def compare_inventory(case, out, co, recipient, producer):
    path = co / "inventory-checks.json"
    if path.exists():
        assert load(path)["status"] == "PASS_PHYSICAL_SLOT_INVENTORY"
        return
    run = specialize(entry.compare_inventory, (
        ("result = reference.saved_recipient(LAYOUT / 'C-v1/C.json.gz')",
         "result = own_recipient"),
        ("producer = load(LAYOUT.parent / 'analysis-tree-original.json')['producer']",
         "producer = own_source_producer")),
        own_recipient=recipient, own_source_producer=producer)
    run(case, out, co)


def compare_tables(out, co, producer):
    # Preserve the existing stream/known-CPU/key/all-RAM comparison and page
    # inventory output. Descriptor page counts come from this new inventory.
    run = specialize(compare.compare, (
        ("producer = load(LAYOUT.parent / 'analysis-tree-original.json')['producer']",
         "producer = own_source_producer"),
        ("assert not pages['duplicates'] and pages['distinct_descriptor_pages'] == 16375",
         "assert not pages['duplicates']")), own_source_producer=producer)
    run(out, co)
    row = load(co / "checks.json")
    assert row["status"] == "PASS_PHYSICAL_SLOT_TABLES"
    row.update(parent_scope="own new I/O-source layout88A78",
               original_and_C_use_their_own_new_parent=True,
               old_layout_RAM_or_state_imported=False,
               source_producer_path=str(producer["_receipt_path"]))
    save(co / "checks.json", row)
    save(out / "checks.json", row)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--target-name", default="target.json.gz")
    parser.add_argument("--parent-reference-name", default="C-v1")
    parser.add_argument("--reference-name", default="C-v1")
    parser.add_argument("--original-context", type=Path,
                        help="default: PARENT/original-context.json.gz")
    parser.add_argument("--producer", type=Path, default=PRODUCER)
    parser.add_argument("--tables-journals", type=Path, default=Q / "sptm-main-source-tables")
    parser.add_argument("--commit-journals", type=Path, default=Q / "sptm-main-source-commit")
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    assert not (args.targets_only and args.reference_only)
    out = Path(os.path.abspath(args.output))
    out.relative_to(Q)  # Existing segment manifests encode paths relative to Q.
    out.mkdir(parents=True, exist_ok=True)
    co = out / args.reference_name
    co.mkdir(exist_ok=True)
    try:
        case = fixture(args.parent)
        ip = out / "input.json.gz"
        if not ip.exists():
            compressed(ip, case)
        assert load(ip) == case, str(ip)
        final = co / "checks.json"
        if final.exists() and load(final).get("status") == "PASS_PHYSICAL_SLOT_TABLES":
            print(load(final), flush=True)
            return
        context_path = args.original_context or args.parent / "original-context.json.gz"
        target_path = args.parent / args.target_name
        source_path = args.parent / args.parent_reference_name / "C.json.gz"
        if not (out / "predecessor.json").exists():
            save(out / "predecessor.json", dict(
                original_parent=str(target_path), C_parent=str(source_path),
                original_architecture=str(context_path), source_producer=str(args.producer),
                entry=hex(commit.fixups.base(case) + 0x88A78),
                stop=hex(commit.fixups.base(case) + 0x89094),
                old_guest_scopes_reexecuted=0, old_C_producers_reexecuted=0,
                old_layout_RAM_or_state_imported=False, native_boot_admission=False))
        if not args.reference_only:
            parent = original_context(context_path)
            run_inventory(case, out, target_path, parent)
            original_tables(case, out, parent,
                            dict(tables=args.tables_journals, commit=args.commit_journals))
        if args.targets_only:
            return
        independent(case, out, co, source_path)
        recipient = saved_recipient(source_path, commit.fixups.base(case))
        producer = own_producer(args.producer)
        producer["_receipt_path"] = str(args.producer)
        compare_inventory(case, out, co, recipient, producer)
        compare_tables(out, co, producer)
    except BaseException:
        save(out / "failure.json", dict(status="FAIL", traceback=traceback.format_exc()))
        raise


if __name__ == "__main__":
    main()
