"""Continue the inherited source DT after the already returned NVMe owner."""
from __future__ import annotations

import argparse
from pathlib import Path
from types import SimpleNamespace

import sptm_nvme_dispatch_check as dispatch
from sptm_io_source_ranges_check import inherited_input
import sptm_uat_initialize_check as uat
from vnode_reference_check import compressed, load, save

io, stacks, f = dispatch.io, dispatch.stacks, dispatch.f
PARENT = io.inventory.ROOT / "io-source-ans/owner/nvme/dispatch"


def source_flags(data):
    assert data["actual_main"] and data["inherited_ADT"]
    assert not data["explicit_defaults_input_at_8A004"]
    assert "isolated_template" not in data


def stage(parent, out, *, callback):
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    start = uat.CALLBACK if callback else uat.START
    case = load(parent / "input.json.gz")
    if callback:
        case["helper_ranges"] += [[0x7139C, 0x714DC], [0x72024, 0x72100], [0x72288, 0x722A4]]
    case["context_scope"] = ("inherited source DT: actual UAT callback until first missing node/input"
                             if callback else "inherited source DT: actual UAT owner3 allocation/publication")
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    base = f.base(case)
    own_path, target_path = co / "C.json.gz", out / "target.json.gz"
    if not own_path.exists():
        saved = load(parent / "C-v1/C.json.gz")
        source_flags(saved)
        assert saved["result"]["stop"] == base + start
        compressed(co / "input-state.json.gz", saved)
        bank = uat.owner.GuardedReads(saved)
        data = uat.reference(case, saved, co, bank, callback=callback)
        compressed(own_path, dispatch.dispatch.carry(saved, data, bank))
        print("UAT callback C" if callback else "UAT owner C", len(data["accesses"]),
              hex(data["result"]["stop"]), flush=True)
    own = load(own_path)
    source_flags(own)
    assert not own["errors"], own["errors"][:2]
    result = own["result"]
    end = result["stop"] - base
    if callback:
        assert result["status"] == 4 and result["pending"]["target"] == result["stop"]
        assert end in (0x94A44, 0x94A84, 0x8D8F8), result
    else:
        assert result["status"] == 0 and end == uat.CALLBACK
    if not target_path.exists():
        saved = load(parent / "target.json.gz")
        source_flags(saved)
        assert saved["stop"] == base + start
        (out / "original").mkdir(exist_ok=True)
        compressed(out / "original/input-state.json.gz", saved)
        bank = uat.owner.GuardedReads(saved)
        data = io.original(case, saved, start, end, register_read=bank.read) if callback else stacks.original(
            case, saved, start, end, register_read=bank.read)
        if callback:
            data.update(status=4, strict=[[4, base + end, base + end, 0]])
        compressed(target_path, dispatch.dispatch.carry(saved, data, bank))
        print("UAT callback original" if callback else "UAT owner original",
              len(data["accesses"]), flush=True)
    target = load(target_path)
    source_flags(target)
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"]
    assert target["strict"] == own["strict"]
    writes = [(pc - base, address, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, address, _, raw in own["accesses"] if mode == "w"]
    if callback:
        pending = result["pending"]
        first = inherited_input(case, target)
        second = inherited_input(case, own)
        assert first["static_subtrees"] == second["static_subtrees"]
        report["static_subtrees"] = first["static_subtrees"]
        assert own["final_state"]["x"][30] == target["frame"]["x"][30] == pending["return_pc"]
        for n in range(8):
            if pending["defined_argument_mask"] >> n & 1:
                assert pending["arguments"][n] == target["frame"]["x"][n]
        event, = [event for event in own["architecture_events"] if event["kind"] == 23]
        assert event["value"] == base + 0x7139C and event["return_pc"] == base + 0x8E570
        record, = [value for pc, address, value in writes if pc == 0x713E4 and address == base + 0x593D8]
        assert (0x8D864, record, 3) in writes and (0x8D868, record + 8, base + 0x5E52) in writes
        call = pending["pc"] - base
        if call == 0x720E4:
            state = own["final_state"]
            assert end == 0x94A84 and pending["return_pc"] == base + 0x720E8
            assert state["x"][0] == base + 0x5E99
            assert (0x720D8, state["sp"] + 8, 0xFFFFFFFF) in writes
            assert not any(pc == base + 0x71444 for _, pc, *_ in own["accesses"])
            report.update(missing_node="/arm-io/sgx", missing_property=None,
                          lookup_result=0xFFFFFFFF, diagnostic_call=hex(base + call))
        elif call == 0x722A0:
            report.update(missing_node=None, missing_property="gfx-shared-region-base",
                          diagnostic_call=hex(base + call))
        else:
            report.update(missing_node=None, missing_property=None,
                          first_unimplemented_callee=hex(result["stop"]))
        report.update(status="PASS_REAL_PENDING", pending=pending,
                      callback_authenticated=True, callback=hex(event["value"]),
                      record=hex(record), queried_node="/arm-io/sgx")
        uat.bindings(out)
    else:
        assert [value for pc, _, value in writes if pc == 0x8D6F4] == [3]
        tags = load(co / "owner-entry-tags.json")
        assert tags["known_mask"] == load(parent / "C-v1/C.json.gz")["final_state"]["known_mask"]
        assert tags["LR_producer"] == hex(base + 0x8A484)
        report.update(status="PASS", callback_pending=True, owner_entry_tags=tags)
    report.update(component="uat", actual_main=True, inherited_ADT=True,
                  explicit_defaults_input_at_8A004=False, isolated_template=False,
                  DT_publications=0, MMIO_accesses=0, original_prefix_words_reexecuted=0,
                  SIMD_comparison=False)
    save(co / "checks.json", report)
    print(report["status"], report["instructions"], report["accesses"], hex(result["stop"]), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    args = parser.parse_args()
    # The already passed return is a parent, never an executable prefix here.
    assert load(args.parent / "C-v1/checks.json")["status"] == "PASS"
    out = dispatch.continuation(SimpleNamespace(output=args.parent), args.parent)
    selected = load(out / "C-v1/checks.json")
    if selected.get("component") == "uat":
        stage(out, out / "uat/owner", callback=False)
        final = stage(out / "uat/owner", out / "uat/initialize", callback=True)
        save(out / "checks.json", dict(status="PASS_SOURCE_POST_NVME_REAL_PENDING",
             pending_scope=str(out / "uat/initialize"), pending=final["pending"],
             static_subtrees=final.get("static_subtrees"),
             missing_node=final.get("missing_node"), missing_property=final.get("missing_property"),
             actual_main=True, inherited_ADT=True, explicit_defaults_input_at_8A004=False,
             isolated_template=False, DT_publications=0, MMIO_accesses=0,
             original_prefix_words_reexecuted=0))
    else:
        save(out / "checks.json", dict(selected, status="PASS_SOURCE_POST_NVME_REAL_PENDING"))


if __name__ == "__main__":
    main()
