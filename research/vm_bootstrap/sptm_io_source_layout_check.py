"""Continue the five-property publication's own DT recipients to layout88A78.

The passed73670..73698 original/C results are input checkpoints. Only the
new main continuation executes; each actor retains its own physical RAM,
preserved caller state, signed return and source-register producer journal.
"""
from __future__ import annotations

import argparse
import copy
import ctypes as C
import inspect
import traceback
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import sptm_entry_slot_layout_check as entry
import sptm_main_source_regions_check as regions
import sptm_post_layout_sprr_domain as source_replay
from vnode_reference_check import U, Bus, Read, Write, Action, Invoke, compressed, load, save

physical = entry.physical
top = entry.top
layout = entry.layout
descriptors = layout.cold.prior.descriptors
fixups = top.fixups
Q = physical.Q
PRIOR = Q / "sptm-entry-slot-cpu/io-source-tree"
OUT = Q / "sptm-entry-slot-cpu/io-source-layout"


def fixture(prior=PRIOR):
    case = copy.deepcopy(load(Path(prior) / "input.json.gz"))
    case["helper_ranges"] = copy.deepcopy(layout.fixture()["helper_ranges"])
    return case


def predecessor(case, prior, out):
    # Read the actual physical entry's saved lineage. Its old source-tree
    # assertions apply before publication, so supply the original prefix case.
    stages, parent, _ = physical.predecessor(physical.fixture(), out)
    target = load(prior / "DT-target.json.gz")
    assert not target["status"] and target["stop"] == fixups.base(case) + 0x73698
    parent = top.after(parent, target)
    compressed(out / "original-stages.json.gz", stages)
    save(out / "source-producer-original.json", load(prior / "analysis-tree-original.json"))
    save(out / "predecessor.json", dict(
        original=str(prior / "DT-target.json.gz"),
        independent_C=str(prior / "C-v1/reference.json.gz"),
        passed_checks=str(prior / "checks.json"),
        stop=target["stop"], original_prefix_words_reexecuted=0,
        C_prefix_producers_reexecuted=0,
        previous_new_words=load(prior / "checks.json")["new_original_words"],
        new_scope=[fixups.base(case) + 0x73698, fixups.base(case) + 0x88A78]))
    return stages, parent


def original_range(case, parent, out):
    """Actual main73914 continuation; no function-ABI caller_frame reset."""
    text = inspect.getsource(physical.dt.original).replace(
        "boundary=base(c)+0x73698", "boundary=base(c)+0x73b4c")
    namespace = dict(vars(physical.dt), bind=descriptors.live.bind)
    exec(compile(text, __file__ + ":main-range", "exec"), namespace)
    return namespace["original"](case, parent, out)


def original_layout(case, stages, parent, out):
    """Use the existing cold source handler from the first vendor write."""
    source = layout.cold.replay_original_cold(case, stages, out)
    text = inspect.getsource(layout.cold.prior.original)
    text = text.replace("boundary=base(c)+0x74efc", "boundary=base(c)+0x88a78")
    text = text.replace("make_vendor=ctrr.vendor_domain", "make_vendor=make_vendor")
    namespace = dict(vars(layout.cold.prior), make_vendor=lambda cc, w, d:
        layout.cold.ColdRangeDomain(cc, w, d, source, layout.cold.BRIDGE))
    exec(compile(text, __file__ + ":cold-layout", "exec"), namespace)
    try:
        return namespace["original"](case, parent, out)
    finally:
        source.source.close()


def targets(case, stages, parent, out):
    real_inspect = inspect

    class OwnInspect:
        @staticmethod
        def getsource(fn):
            text = real_inspect.getsource(fn)
            if fn is fixups.original:
                marker = "pp=load(Q/'sptm-entry-pauth/cold-source-ready-target.json.gz')['frame']"
                assert marker in text
                text = text.replace(marker, "pp=parent['entry_backend_frame']")
            return text

    targets = {}
    plans = (
        ("header", top.header.original, 0x751F0),
        ("first-entropy", top.entropy.original, 0x736CC),
        ("tail", top.tail.original, 0x736F4),
        ("workspace", descriptors.mainws.original_main, 0x73914),
        ("range", original_range, 0x73B4C),
        ("descriptors", descriptors.descriptor_original, 0x74D38),
        ("layout", lambda cc, pp, oo: original_layout(cc, stages, pp, oo), 0x88A78),
    )
    with patch.object(physical.dt, "inspect", OwnInspect):
        for label, run, end in plans:
            folder = out / label
            folder.mkdir(exist_ok=True)
            path = out / ("target.json.gz" if label == "layout" else label + "-target.json.gz")
            if not path.exists():
                compressed(path, run(case, parent, folder))
            target = load(path)
            assert target["initial_frame"]["x"] == parent["frame"]["x"], label
            assert target["stop"] == fixups.base(case) + end, (label, target["strict"])
            targets[label] = target
            print(dict(scope=label, words=target["instructions"],
                       accesses=len(target["accesses"]), stop=hex(target["stop"])), flush=True)
            if label == "header":
                top.header.register_proof(case, target, out)
            parent = top.after(parent, target)
    compressed(out / "original-context.json.gz", parent)
    return targets


def restore_recipient(case, saved, out, continuation, *, prior=PRIOR):
    """Recreate only the own-C DT continuation's bus and architectural owner."""
    own = saved["continuation"]["continuation"]["continuation"]
    snapshot = dict(overlays=own["overlays"], architecture=saved["architecture"],
                    standard_pauth_keys=saved["continuation"]["standard_pauth_keys"])
    reader, domain = regions.restore_C(case, snapshot)
    replay = source_replay.Provider(case, snapshot, "C", domain, out / "source-replay")
    rows, paths, events, errors, strict, calls = [], [], [], [], [], []
    try:
        assert replay.failure is None, replay.failure
        # Restore the separate software source instance solely by its own
        # recorded source calls. The current main CPU's roots remain its own.
        domain.source = replay.replay.source
        domain.host = replay.replay.host
        actual = replay.replay.state()
        for field in ("community_SPRR", "host_registers", "host_events"):
            assert actual[field] == saved["architecture"][field], field
        words, decoded, _ = physical.dt.bind(case)
        domain.main_words.update(words)
        domain.main_decoded.update(decoded)

        def translate(address, size):
            physical_address, path = fixups.mmu.tables.walk(reader,
                domain.regs["ttbr1_el1" if address >> 63 else "ttbr0_el1"], address)
            if physical_address is None:
                raise physical.dt.Unbacked(address, size, "own C-produced translation missing")
            return physical_address, path

        @Read
        def read(_, pc, address, size, value):
            pa = address
            try:
                pa, path = translate(address, size)
                raw = reader.read(pa, size)
            except physical.dt.Unbacked as exc:
                strict.append([1, pc, pa, size, str(exc)])
                return 0
            value[0] = int.from_bytes(raw, "little")
            rows.append(["r", pc, address, size, raw.hex()])
            paths.append(dict(mode="r", pc=pc, VA=address, PA=pa, bytes=size, path=path))
            return 1

        @Write
        def write(_, pc, address, size, value):
            pa = address
            try:
                pa, path = translate(address, size)
                raw = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
                domain.write_physical(pa, raw)
            except physical.dt.Unbacked as exc:
                strict.append([2, pc, pa, size, str(exc)])
                return 0
            rows.append(["w", pc, address, size, raw.hex()])
            paths.append(dict(mode="w", pc=pc, VA=address, PA=pa, bytes=size, path=path))
            return 1

        @Action
        def action(_, kind, pc, operand, value):
            modifier = value[0]
            try:
                if kind == 17:
                    value[0] = domain.pac(kind, pc, operand, modifier)
                    events.append(copy.deepcopy(domain.pac_events[-1]))
                elif kind in (18, 19):
                    assert domain.main_decoded[pc][0] == "retab"
                    domain.cpu.reg_write(fixups.rid(30), operand)
                    domain.cpu.reg_write(fixups.A.UC_ARM64_REG_SP, modifier)
                    domain.cpu.emu_start(pc, 0, count=1)
                    value[0] = domain.cpu.reg_read(fixups.A.UC_ARM64_REG_PC)
                    events.append(dict(kind=kind, pc=pc,
                        word=int.from_bytes(domain.main_words[pc], "little"),
                        operand=operand, modifier=modifier, value=value[0],
                        execution="actual original Unicorn PAuth instruction"))
                else:
                    raise ValueError("unresolved architecture action " + str(kind))
                return 1
            except Exception as exc:
                errors.append(str(exc))
                strict.append([3, pc, int.from_bytes(domain.main_words[pc], "little"), 0])
                return 0

        @Invoke
        def invoke(_, pending, result):
            call = pending.contents
            calls.append(fixups.main.image.vr.pl.serial(call))
            result.contents.status = 4
            result.contents.stop = call.target
            result.contents.missing = call.target
            return 0

        bus = Bus(None, read, read, write, action)
        context = dict(domain=domain, reader=reader, dt_bus=bus,
            dt_result=SimpleNamespace(**own["result"]), dt_accesses=rows,
            dt_callbacks=(read, write, action, invoke),
            entry_frame=dict(x=own["entry_registers"], sp=own["entry_sp"]),
            defined_preserved_mask=own["defined_preserved_mask"],
            dt_signed_lr=own["retab_signed_lr"])
        suffix = continuation(context)
        # The header's real BL751F0 is an intentional pending seam; its
        # enclosing entropy model consumes that call on this same recipient.
        assert not errors and not strict, (errors, strict)
        result = copy.deepcopy(saved)
        result["continuation"]["continuation"]["continuation"]["continuation"] = suffix
        result["resume_receipt"] = dict(source=str(prior / "C-v1/reference.json.gz"),
            C_prefix_producers_reexecuted=0, original_state_imported=False,
            source_calls_replayed=replay.replay_calls,
            saved_C_DT_stop=own["result"]["stop"], current_main_CPU_replaced=False,
            actual_intermediate_calls=calls)
        return result
    finally:
        replay.close()
        reader.close()


def reference(case, stages, prior, out):
    saved = load(prior / "C-v1/reference.json.gz")

    def recipient(cc, ss, oo, *, continuation=None):
        assert cc is case and ss is stages and continuation is not None
        return restore_recipient(case, saved, out, continuation, prior=prior)

    return layout.reference(case, stages, out, dt_reference=recipient)


def compare(case, targets, own, out):
    reports = []
    checks = (
        ("header", lambda dest: top.header.compare(case, targets["header"], own,
            set(load(out.parent / "register-definition-proof.json")["final_known_GPRs"]), dest)),
        ("first-entropy", lambda dest: top.entropy.compare(case, targets["first-entropy"], own, dest)),
        ("tail", lambda dest: top.tail.compare(case, targets["tail"], own, dest)),
        ("workspace", lambda dest: descriptors.mainws.composed_compare(case, targets["workspace"], own, dest)),
        ("descriptors", lambda dest: descriptors.compare(case, targets["descriptors"], own, dest)),
        ("layout", lambda dest: layout.compare(case, targets["layout"], own, dest)),
    )
    for label, check in checks:
        dest = out / label
        dest.mkdir(exist_ok=True)
        report = check(dest)
        reports.append(dict(scope=label, **report))
    rg = descriptors.find(own)["range"]
    target = targets["range"]
    errors = [key for key in ("accesses", "translated_accesses", "architecture_events",
        "overlays", "standard_pauth_keys") if target[key] != rg[key]]
    state, frame = rg["state"], target["frame"]
    wrong = [j for j in range(31) if state["known_mask"] >> j & 1 and state["x"][j] != frame["x"][j]]
    if wrong or (state["sp"], state["pc"]) != (frame["sp"], frame["pc"]):
        errors.append("range known CPU " + str(wrong))
    if rg["result"]["status"] or rg["result"]["stop"] != target["stop"] or rg["strict"] or rg["calls"]:
        errors.append("range status/strict/calls")
    reports.append(dict(scope="range", status="FAIL" if errors else "PASS", errors=errors,
        new_original_words=target["instructions"], ordered_accesses=len(target["accesses"])))
    errors = [report["scope"] + ": " + str(error) for report in reports for error in report["errors"]]
    row = dict(status="FAIL" if errors else "PASS_SPTM_IO_SOURCE_LAYOUT", errors=errors,
        stages=reports, new_original_words=sum(t["instructions"] for t in targets.values()),
        ordered_accesses=sum(len(t["accesses"]) for t in targets.values()),
        old_guest_words_reexecuted=0, old_C_producers_reexecuted=0,
        stop=hex(targets["layout"]["stop"]), next_unexecuted_PC=hex(targets["layout"]["stop"]),
        C_uses_own_DT_checkpoint=True, original_state_imported_into_C=False,
        five_property_source_publication=True, native_boot_admission=False)
    save(out / "checks.json", row)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--prior", type=Path, default=PRIOR)
    parser.add_argument("--reference-name", default="C-v1")
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    out, prior = args.output.resolve(), args.prior.resolve()
    out.mkdir(parents=True, exist_ok=True)
    case = fixture(prior)
    path = out / "input.json.gz"
    if not path.exists():
        compressed(path, case)
    assert load(path) == case, "changed input requires a new output root"
    if not (out / "experiment.json").exists():
        save(out / "experiment.json", dict(
            hypothesis="the five-property DT's saved independent recipients produce layout on actual main",
            expected="all new ordered accesses, physical RAM, PAuth/source actions and known CPU state match through88A78",
            reject="old node replacement, original state imported into C, register handoff override or passed prefix rerun",
            source_tree_predecessor=str(prior), old_guest_words_reexecuted=0,
            old_C_producers_reexecuted=0))
    try:
        stages, parent = predecessor(case, prior, out)
        produced = targets(case, stages, parent, out)
        if args.targets_only:
            return
        co = out / args.reference_name
        co.mkdir(exist_ok=True)
        path = co / "C.json.gz"
        if not path.exists():
            compressed(path, reference(case, stages, prior, co))
        row = compare(case, produced, load(path), co)
        save(out / "checks.json", row)
        print(dict(status=row["status"], words=row["new_original_words"],
            accesses=row["ordered_accesses"], stop=row["stop"], errors=row["errors"], output=str(out)), flush=True)
        assert not row["errors"], row["errors"]
    except BaseException:
        save(out / "failure.json", dict(status="FAIL", traceback=traceback.format_exc()))
        raise


if __name__ == "__main__":
    main()
