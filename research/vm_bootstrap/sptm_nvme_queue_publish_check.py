"""Publish the real eight-page NVMe queue and preserve its next dependency."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

import sptm_nvme_resume_check as prior
from sptm_io_ranges_check import Result
from vnode_reference_check import Action, Bus, U, compressed, load, save

io, stacks, owner = prior.io, prior.stacks, prior.owner
START = 0x8D6CC
PARENT, OUT = prior.OUT / "queue-pages", prior.OUT.parent / "queue-publish"


def reference(case, saved, co, bank, tags):
    modules = ("nvme_queue_publish", "io_owner_publish", "io_owner", "sart_map", "qsort")
    fn = io.inventory.build(co, modules).vm_sptm_nvme_queue_publish_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, U, C.POINTER(Result), state]
    def call(bus, base, entry, initial, boundary, result, final):
        upstream = C.cast(bus, C.POINTER(Bus)).contents
        @Action
        def action(opaque, kind, pc, operand, value):
            if kind == 17 and pc == base + 0x8D674:
                live = C.cast(final, state).contents
                assert live.x[30] == base + 0x78710 and live.sp == value[0]
                save(co / "queue-call-entry-tags.json", dict(entry=hex(pc),
                     known_mask=live.known_mask, LR_producer=hex(base + 0x7870C),
                     capture="own C live input at actual second queue PACIBSP callback",
                     original_state_imported=False, saved_values_imported=False))
            return upstream.action(opaque, kind, pc, operand, value)
        child_bus = Bus(upstream.opaque, upstream.read, upstream.physical, upstream.write, action)
        return fn(C.byref(child_bus), base, initial, tags, result, final)
    # The C body runs until an actual unresolved dependency. Its stop is then
    # independently reached by original words on the original actor's RAM.
    return stacks.reference(case, saved, START, 0, call, result_type=Result,
                            register_read=bank.read, pointer_action=io.pointer_action)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--tags", type=Path, default=prior.OUT / "C-v1/queue-call-entry-tags.json")
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--reference-name", default="C-v1")
    args = parser.parse_args()
    out, co = args.output, args.output / args.reference_name
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved NVMe queue-publication PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[0x78654, 0x78710], [0x87A74, 0x87B50]]
    case["context_scope"] = "NVMe eight-page owner publication, queue PA/VA and next real mapping dependency"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    tags = load(args.tags)
    assert tags["entry"] == hex(io.f.base(case) + 0x8D674)
    assert not tags["original_state_imported"] and not tags["saved_values_imported"]
    save(co / "saved-known-source.json", dict(tags, source=str(args.tags)))
    own_path, target_path = co / "C.json.gz", out / "target.json.gz"
    if not own_path.exists():
        saved = load(args.parent / "C-v1/C.json.gz")
        assert saved["result"]["stop"] == io.f.base(case) + START
        compressed(co / "input-state.json.gz", saved)
        bank = owner.GuardedReads(saved)
        step = reference(case, saved, co, bank, tags["known_mask"])
        compressed(own_path, prior.prior.previous.dispatch.carry(saved, step, bank))
        print("C", len(step["accesses"]), hex(step["result"]["stop"]), flush=True)
    own = load(own_path)
    assert not own["errors"], own["errors"][:2]
    result = own["result"]
    assert result["status"] == 4 and result["pending"]["target"], result
    end = result["stop"] - io.f.base(case)
    if not target_path.exists():
        saved = load(args.parent / "target.json.gz")
        assert saved["stop"] == io.f.base(case) + START
        (out / "original").mkdir(exist_ok=True)
        compressed(out / "original/input-state.json.gz", saved)
        bank = owner.GuardedReads(saved)
        step = io.original(case, saved, START, end, register_read=bank.read)
        step.update(status=4, strict=[[4, result["stop"], result["stop"], 0]])
        compressed(target_path, prior.prior.previous.dispatch.carry(saved, step, bank))
        print("original", len(step["accesses"]), flush=True)
    target = load(target_path)
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"]
    base = io.f.base(case)
    writes = [(pc - base, a, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, a, _, raw in own["accesses"] if mode == "w"]
    owners = [(a, v) for pc, a, v in writes if pc == 0x8D6F4]
    assert len(owners) == 8 and all(v == 2 for _, v in owners)
    assert [a for a, _ in owners] == [owners[0][0] + i * 16 for i in range(8)]
    record, = [a - 0x750 for pc, a, _ in writes if pc == 0x78664]
    physical, = [v for pc, _, v in writes if pc == 0x78664]
    virtual, = [v for pc, _, v in writes if pc == 0x78668]
    parent = load(args.parent / "target.json.gz")
    assert physical == parent["frame"]["x"][0] == 0x3009270000
    assert target["frame"]["x"][:3] == own["final_state"]["x"][:3]
    report.update(status="PASS", component="NVMe", queue_pages=8, owner_index=2,
                  metadata_owner_stores=[hex(a) for a, _ in owners], record=hex(record),
                  queue_physical=hex(physical), queue_virtual=hex(virtual),
                  next_dependency=hex(result["pending"]["target"]),
                  pending_call=hex(result["pending"]["pc"]),
                  MMIO_accesses=0, original_prefix_words_reexecuted=0,
                  isolated_template_lookup="isolated_template" in target, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], hex(result["stop"]), flush=True)


if __name__ == "__main__":
    main()
