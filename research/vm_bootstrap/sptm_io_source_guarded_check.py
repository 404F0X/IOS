"""New I/O source branch: own74F90 -> SPRR/GXF/guarded -> I/O inventory8A004.

Only the selected parent's original and independent-C recipients execute.
Cold software-register journals are reconstructed on each actor's own source
handle, and bound to that actor's new physical-entry checkpoint. The twelve
range writes come from the new source-layout producer, never the old layout.
No DT publication, default-node projection or template replacement occurs.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import copy
from pathlib import Path
import traceback
from unittest.mock import patch

import sptm_post_layout_sprr_check as sprr
import sptm_post_layout_sprr_domain as cold
import sptm_gxf_setup_check as setup
import sptm_guarded_entry_check as guarded
import sptm_post_guard_check as post
import sptm_post_guard_domain as protection
import sptm_post_guard_nxs_check as nxs
import sptm_post_guard_controls_check as controls
import sptm_io_inventory_check as inventory
from vnode_reference_check import compressed, load, save

stacks = sprr.stacks
Q = stacks.init.cpu.Q
ROOT = Q / "sptm-entry-slot-cpu"
PARENT = ROOT / "io-source-cpu/lookup/reservation/permissions/serial-cpu/cpu-init/stacks/all-stacks"
OUT = ROOT / "io-source-guarded"
STAGES = ("sprr", "gxf-setup", "guarded-entry", "post-guard", "nxs",
          "thread-pointer", "controls", "io-inventory")
ATTRIBUTES = {("/", "#address-cells"), ("/", "#size-cells"),
              ("/arm-io", "#address-cells"), ("/arm-io", "#size-cells"),
              ("/arm-io", "ranges")}
SOURCE_INPUTS = ("image_load_base", "fields", "source_library", "CPU_context",
    "barrier_domain", "known_private_SP_EL0_extension", "source_host_registers",
    "source_host_writes", "source_host_sysops", "source_host_symbols",
    "source_host_capabilities", "pauth_backend_access", "pauth_mpidr",
    "pauth_poll_zero", "pauth_warm_component", "mmu_standard_inputs",
    "mmu_community_shadow", "mmu_ordering")


def default_sources():
    return dict(
        physical_case=ROOT / "io-source-tree/input.json.gz",
        physical_original=ROOT / "io-source-layout/original-stages.json.gz",
        physical_C=ROOT / "io-source-tree/C-v1/reference.json.gz",
        control_C=Q / "sptm-entry-source-control/C/source-SPRR-complete-host-C.json.gz",
        pauth_C=Q / "sptm-entry-pauth/C/cold-source-ready-C.json.gz",
        layout_original=ROOT / "io-source-layout/target.json.gz",
        layout_C=ROOT / "io-source-layout/C-v1/C.json.gz")


def actor_file(root, own):
    return Path(root) / ("C-v1/C.json.gz" if own else "target.json.gz")


def case_path(parent, explicit=None):
    if explicit is not None:
        return Path(explicit)
    for root in (Path(parent), Path(parent).parent):
        path = root / "input.json.gz"
        if path.is_file():
            return path
    return Path(parent).parent / "input.json.gz"


def paths(out):
    sprr_out = out / "post-layout-sprr/source"
    setup_out = sprr_out / "gxf-setup/source"
    guarded_out = setup_out / "guarded-entry"
    post_out = guarded_out / "post-guard/source"
    nxs_out = post_out / "nxs-continuation"
    return dict(sprr=sprr_out, **{"gxf-setup": setup_out, "guarded-entry": guarded_out,
        "post-guard": post_out, "nxs": nxs_out,
        "thread-pointer": out / "post-guard-controls/before-controls",
        "controls": out / "post-guard-controls/source", "io-inventory": out / "io-inventory"})


def ready(parent, input_path, sources, targets_only=False):
    required = [input_path, actor_file(parent, False), *sources.values()]
    if not targets_only:
        required.append(actor_file(parent, True))
        required.append(Path(parent) / "C-v1/checks.json")
    return sorted({str(path) for path in required if not Path(path).is_file()})


def input_at(folder, case):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "input.json.gz"
    if not path.exists():
        compressed(path, case)
    assert load(path) == case, "changed parent/input needs a new output root: " + str(folder)


def source_scope(case, sources):
    """An explicit common cold ancestor, plus each new actor's own MMU end."""
    ancestor = load(sources["physical_case"])
    changed = [key for key in SOURCE_INPUTS if case.get(key) != ancestor.get(key)]
    assert not changed, ("cold source producer inputs changed", changed)
    return dict(paths={name: str(path) for name, path in sources.items()},
        unchanged_cold_source_inputs=list(SOURCE_INPUTS),
        C_control_pauth_origin="own historical independent-C journals of the common cold ancestor",
        C_MMU_and_binding_origin=str(sources["physical_C"]),
        original_cold_origin=str(sources["physical_original"]),
        range_origin="new source-layout same-main writes766C0..76718",
        final_source_bank_assigned=False, old_guest_words_reexecuted=0)


@contextmanager
def providers(sources):
    """Select explicit lineage in private subclasses; shared defaults survive."""
    original_cold = cold.Provider
    original_protection = protection.Provider

    class ScopedCold(original_cold):
        def __init__(self, case, saved, actor, domain, output):
            super().__init__(case, saved, actor, domain, output)
            path = sources["physical_original"] if self.actor == "original" else sources["physical_C"]
            predecessor = load(path)
            expected = (predecessor[3] if self.actor == "original" else predecessor)["architecture"]
            if self.failure is None:
                observed = self.replay.state()
                for field in ("community_SPRR", "host_registers", "host_events"):
                    if (observed[field] != expected[field] or
                        field in saved["architecture"] and observed[field] != saved["architecture"][field]):
                        self.failure = dict(reason="new own cold ancestor binding differs", field=field)
                        break
            self._receipt()
            save(self.output / "new-source-lineage.json", dict(
                actor=self.actor, archives=self.journal, failure=self.failure,
                current_parent_source_bank_verified=self.failure is None,
                own_physical_source_binding=str(path),
                parent_source_snapshot_present="community_SPRR" in saved["architecture"],
                source_completed_fields_assigned=0, current_CPU_replaced=False,
                guest_words_reexecuted=0))

        def _load(self, relative):
            if self.actor == "original":
                index = (0 if relative.startswith("sptm-entry-tables/") else
                         1 if relative.startswith("sptm-entry-source-control/") else
                         2 if relative.startswith("sptm-entry-pauth/") else
                         3 if relative.startswith("sptm-entry-mmu/") else None)
                assert index is not None, relative
                path = sources["physical_original"]
                data = load(path)[index]
                pointer = "/" + str(index)
            else:
                key = ("control_C" if relative.startswith("sptm-entry-source-control/") else
                       "pauth_C" if relative.startswith("sptm-entry-pauth/") else
                       "physical_C" if relative.startswith("sptm-entry-mmu/") else None)
                assert key is not None, relative
                path, pointer = sources[key], ""
                data = load(path)
            self.journal.append(dict(path=str(path), JSON_pointer=pointer, actor=self.actor,
                architecture_events=len(data.get("architecture_events", [])),
                requested_ancestor=relative, new_source_scope=True))
            return data

    class ScopedProtection(original_protection):
        def _ranges(self, actor):
            source_paths = {"original": str(sources["layout_original"]),
                            "C": str(sources["layout_C"])}
            journal = load(Path(source_paths[actor]))
            if actor == "C":
                while journal.get("scope") != "same-main-arm-io-ctrr":
                    journal = journal["continuation"]
            events = [event for event in journal["architecture_events"]
                      if event.get("kind") == 13 and event.get("source_register")]
            assert len(events) == 12
            before = copy.deepcopy(self.source.state())
            host_before, event_count = copy.deepcopy(self.host.registers), len(self.host.events)
            writes = []
            for index, event in enumerate(events):
                assert event["pc"] == self.base + 0x766C0 + index * 8
                assert event["known"] and event["source_events"] == []
                register = event["source_register"]
                result = self.source.call("guest_masked", self.host,
                    register=register, value=event["operand"])
                readback = self.source.call("guest_masked", self.host,
                    register=register, is_read=True)
                assert result["completed"] and readback["completed"]
                assert result["events"] == readback["events"] == []
                assert readback["result"] == event["value"]
                writes.append(dict(pc=event["pc"], word=event["word"], register=register,
                    operand=event["operand"], value=readback["result"]))
            ranges = self.source.range_state(self.host, include_aliases=True, include_el12=True)
            assert ranges["completed"]
            assert ranges["values"] == journal["architecture_bank"]["range_state"]["values"]
            assert self.source.state() == before and self.host.registers == host_before
            assert len(self.host.events) == event_count
            ranges = {key: value for key, value in ranges.items() if key != "handle"}
            return dict(source_pin=protection.guarded.source.PIN, range_state=ranges,
                journals=source_paths, producer_scope="same-main-arm-io-ctrr",
                original_producer_order="new source-layout before SPRR/GXF/guarded entry",
                source_reconstruction_order="after guarded source replay; disjoint masked storage",
                source_and_host_nonrange_state_unchanged=True, writes_and_readbacks=writes,
                completed_register_fields_assigned=0, old_guest_words_executed=0)

    with ExitStack() as scope:
        scope.enter_context(patch.object(cold, "Provider", ScopedCold))
        scope.enter_context(patch.object(protection, "Provider", ScopedProtection))
        scope.enter_context(patch.object(nxs, "Provider", ScopedProtection))
        yield


def boundary(case, name, target):
    base = stacks.f.base(case)
    expected = dict(sprr=0x74F94, **{"gxf-setup": 0x6B8AC,
        "guarded-entry": 0x74FA4, "post-guard": 0x7534C, "nxs": 0x75354,
        "thread-pointer": 0x75508, "controls": 0x74FB8, "io-inventory": 0x8A004})
    if name == "thread-pointer":
        assert target["stop"] - base in controls.CONTROL, (
            name, hex(target["stop"] - base), target["strict"])
    else:
        assert target["stop"] == base + expected[name], (name, hex(target["stop"] - base), target["strict"])
    if name == "gxf-setup":
        assert target["strict"] == [[4, base + 0x6B8AC, setup.GENTER_WORD, 0]]
    elif name == "post-guard":
        assert target["strict"] == [[3, base + 0x7534C, protection.NXSBarrier.WORD, 0]]
    elif name in ("nxs", "thread-pointer"):
        assert len(target["strict"]) == 1 and target["strict"][0][:2] == [3, target["stop"]]
    else:
        assert not target["strict"], (name, target["strict"])


def compare(case, name, parent, folder):
    target, own = load(actor_file(folder, False)), load(actor_file(folder, True))
    assert not own["errors"], own["errors"]
    if name in ("nxs", "thread-pointer", "controls"):
        target = controls.comparable_slots(copy.deepcopy(target))
        own = controls.comparable_slots(copy.deepcopy(own))
    report = stacks.init.cpu.compare_state(target, own)
    keys = {"sprr": ("post_layout_sprr",), "gxf-setup": ("post_layout_gxf",),
        "guarded-entry": ("guarded_entry",), "post-guard": ("post_guard",),
        "nxs": ("post_guard", "nxs", "saved_slot_known_mask"),
        "thread-pointer": ("post_guard", "nxs", "saved_slot_known_mask", "guarded_slots",
                           "control_slots", "initial_control_slots", "later_barriers"),
        "controls": ("post_guard", "nxs", "saved_slot_known_mask", "guarded_slots",
                     "control_slots", "initial_control_slots", "later_barriers"),
        "io-inventory": ("post_guard", "guarded_slots", "control_slots")}[name]
    for key in keys:
        assert target[key] == own[key], (name, key)
    if name in ("sprr", "gxf-setup", "guarded-entry"):
        assert target["accesses"] == []
    if name == "guarded-entry":
        assert target["guarded_entry"]["GENTER_completed"]
        assert target["architecture"]["PSTATE"] == own["architecture"]["PSTATE"]
    if name == "controls":
        base = stacks.f.base(case)
        assert target["architecture"]["registers"]["tpidr_el2"] == base + 0x9C030
        assert target["accesses"][-1][1:] == [base + 0x74FB4, base + 0x9C031, 1, "01"]
        assert own["post_guard"]["backend"]["gxf_stored"]["GXF_ENTER_EL1"] == base + 0x603F8
    if name == "io-inventory":
        report = inventory.check(case, load(actor_file(parent, False)), target, own)
    boundary(case, name, target)
    report.update(status="PASS", scope=name, actual_main=True,
        original_prefix_words_reexecuted=0, C_parent_producers_reexecuted=0,
        source_branch="five-property source publication plus896A8 SART/CPU/defaults input",
        continuation_complete=not target["strict"], native_boot_admission=False)
    save(folder / "C-v1/checks.json", report)
    return report


def prepare_stage(previous, name, out, parent, tree):
    case = copy.deepcopy(previous)
    if name == "sprr":
        case["helper_ranges"] += [[sprr.START, sprr.END], [0x6B7AC, 0x6B838]]
    elif name == "gxf-setup":
        case["helper_ranges"] += [[setup.START, 0x74FA4], [0x6B884, setup.END]]
    elif name == "guarded-entry":
        case["helper_ranges"] += [[0x6B838, 0x6B884]]
    elif name == "post-guard":
        receipt = post.bind(case)
        save(out / "source.json", receipt)
    elif name == "nxs":
        case["helper_ranges"] += [[0x6B7C4, 0x6B7C8]]
        case["post_guard_nxs_domain"] = dict(enabled=True, admission=copy.deepcopy(nxs.ARM_ADMISSION),
            outstanding=dict(explicit_memory=0, implicit_memory=0, cache_maintenance=0,
                TLB_maintenance=0, other_maintenance=0, applicable_features=0),
            backend="explicit single-PE synchronous Normal-RAM DSB nXS completion")
    elif name in ("thread-pointer", "controls"):
        start = controls.THREAD if name == "thread-pointer" else (
            load(actor_file(tree["thread-pointer"], False))["stop"] - stacks.f.base(case))
        assert name == "thread-pointer" or start in controls.CONTROL
        case["post_guard_controls"] = dict(start=start, control_initializers=name == "controls",
            source_registers_shared=True, native_control_values_observed=False)
    elif name == "io-inventory":
        case["helper_ranges"] += [[inventory.START, 0x74FC4], [0x89ED8, 0x8A008]]
    case["context_scope"] = "new I/O source physical-main continuation: " + name
    case["io_source_guarded_lineage"] = dict(parent=str(parent), output=str(tree["io-inventory"].parent),
        new_DT_input_only_at_source_and896A8=True, DT_republished_here=False)
    return case


def produce(case, name, saved, own, folder, parent, tree):
    if name == "sprr":
        return sprr.reference(case, saved, folder, True) if own else sprr.original(case, saved, folder, True)
    if name == "gxf-setup":
        return setup.reference(case, saved, folder, True) if own else setup.original(case, saved, folder, True)
    if name == "guarded-entry":
        return guarded.actor(case, load(actor_file(tree["sprr"], own)), saved, folder, own)
    if name == "post-guard":
        return post.actor(case, parent, saved, folder, own, True)
    if name == "nxs":
        return nxs.actor(case, parent, saved, folder, own, True, nxs.ARM_ADMISSION)
    if name in ("thread-pointer", "controls"):
        stop = saved["result"]["stop"] if own else saved["stop"]
        start = controls.THREAD if name == "thread-pointer" else stop - stacks.f.base(case)
        assert name == "thread-pointer" or start in controls.CONTROL
        return nxs.actor(case, parent, saved, folder, own, True, saved["nxs"]["admission"],
            segment=controls.Segment(tree["nxs"], start))
    assert name == "io-inventory"
    value = (inventory.reference(case, saved, folder) if own else
             stacks.original(case, saved, inventory.START, inventory.END))
    return inventory.inherit(saved, value)


def run(parent=PARENT, out=OUT, *, input_file=None, sources=None, through=STAGES[-1], targets_only=False):
    parent, out = Path(parent).resolve(), Path(out).resolve()
    sources = {key: Path(value).resolve() for key, value in (sources or default_sources()).items()}
    ip = case_path(parent, input_file)
    missing = ready(parent, ip, sources, targets_only)
    if missing:
        raise FileNotFoundError("new parent/source inputs not ready: " + "; ".join(missing))
    case = load(ip)
    edits = {(item["path"], item["key"]) for item in case["publication"]["edits"]}
    assert ATTRIBUTES <= edits, "select the five-property source branch"
    base = stacks.f.base(case)
    for own in ((False,) if targets_only else (False, True)):
        saved = load(actor_file(parent, own))
        stop = saved["result"]["stop"] if own else saved["stop"]
        assert stop == base + sprr.START and not saved["strict"], "parent must be its own74F90 stack end"
    out.mkdir(parents=True, exist_ok=True)
    save(out / "source-paths.json", source_scope(case, sources))
    save(out / "experiment.json", dict(
        hypothesis="new source-tree CPU stack recipients reach8A004 through actual source-backed guarded setup",
        expected="each new actor retains own RAM/CPU/DT; source calls and all new ordered operations agree",
        reject="old-scope final bank, node/RAM/Frame transplant, firmware patch or nXS NOP",
        parent=str(parent), old_guest_words_reexecuted=0, source_completed_fields_assigned=0))
    tree, reports, previous = paths(out), [], parent
    with providers(sources):
        for name in STAGES:
            folder = tree[name]
            (folder / "C-v1").mkdir(parents=True, exist_ok=True)
            case = prepare_stage(case, name, folder, parent, tree)
            input_at(folder, case)
            target_path = actor_file(folder, False)
            if not target_path.exists():
                compressed(target_path, produce(case, name, load(actor_file(previous, False)),
                    False, folder, previous, tree))
            target = load(target_path)
            boundary(case, name, target)
            if not targets_only:
                cp = actor_file(folder, True)
                if not cp.exists():
                    compressed(cp, produce(case, name, load(actor_file(previous, True)),
                        True, folder / "C-v1", previous, tree))
                check = folder / "C-v1/checks.json"
                report = load(check) if check.exists() else compare(case, name, previous, folder)
                assert report["status"] == "PASS", report
                reports.append(report)
            print(dict(scope=name, words=target["instructions"], accesses=len(target["accesses"]),
                stop=hex(target["stop"]), compared=not targets_only), flush=True)
            previous = folder
            if name == through:
                break
    row = dict(status="TARGETS_SAVED" if targets_only else "PASS_SPTM_IO_SOURCE_GUARDED",
        through=through, final_directory=str(previous), reports=reports,
        stop=hex(target["stop"]), next_interface=dict(parent=str(previous),
            case=str(previous / "input.json.gz"), original=str(actor_file(previous, False)),
            independent_C=str(actor_file(previous, True))),
        source_paths={key: str(value) for key, value in sources.items()},
        original_prefix_words_reexecuted=0, C_parent_producers_reexecuted=0,
        source_bank_fields_assigned=0, DT_publications=0, original_state_imported_into_C=False)
    save(out / ("targets.json" if targets_only else "checks.json"), row)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--through", choices=STAGES, default=STAGES[-1])
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--prepare-only", action="store_true", help="list required paths; execute no CPU/source call")
    for key, default in default_sources().items():
        parser.add_argument("--" + key.replace("_", "-"), type=Path, default=default)
    args = parser.parse_args()
    sources = {key: getattr(args, key) for key in default_sources()}
    if args.prepare_only:
        print(dict(parent=str(args.parent), input=str(case_path(args.parent, args.input)),
            required_source_paths={key: str(path) for key, path in sources.items()},
            missing=ready(args.parent, case_path(args.parent, args.input), sources, args.targets_only),
            stages={key: str(path) for key, path in paths(args.output).items()},
            CPU_instructions_executed=0, source_calls_executed=0), flush=True)
        return
    try:
        result = run(args.parent, args.output, input_file=args.input, sources=sources,
            through=args.through, targets_only=args.targets_only)
        print(result["status"], result["stop"], result["final_directory"], flush=True)
    except BaseException:
        args.output.mkdir(parents=True, exist_ok=True)
        save(args.output / "failure.json", dict(traceback=traceback.format_exc()))
        raise


if __name__ == "__main__":
    main()
