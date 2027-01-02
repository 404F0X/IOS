"""Resume the live NVMe formatter result to its real eight-page request."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

import sptm_nvme_initialize_check as prior
from vnode_reference_check import Action, Bus, U, compressed, load, save

io, stacks, owner = prior.io, prior.stacks, prior.owner
START, END = 0x788A8, 0x87334
PARENT, OUT = prior.OUT / "format", prior.OUT / "resume"


def reference(case, saved, co, bank, tags):
    fn = io.inventory.build(co, ("nvme_resume", "io_owner", "io_ranges", "debug_header")).vm_sptm_nvme_resume_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, U, C.POINTER(prior.previous.dispatch.prior.parse.Result), state]
    def call(bus, base, entry, initial, boundary, result, final):
        upstream = C.cast(bus, C.POINTER(Bus)).contents
        @Action
        def action(opaque, kind, pc, operand, value):
            if kind == 17 and pc == base + 0x8D674:
                # The outer model has set the real BL's LR and is now inside
                # the linked child. Its output still holds that exact input;
                # the child writes its separate temporary state until return.
                live = C.cast(final, state).contents
                assert live.x[30] == base + 0x78654 and live.sp == value[0]
                save(co / "queue-call-entry-tags.json", dict(entry=hex(pc),
                     known_mask=live.known_mask, LR_producer=hex(base + 0x78650),
                     capture="own C live input at actual child PACIBSP callback",
                     original_state_imported=False, saved_values_imported=False))
            return upstream.action(opaque, kind, pc, operand, value)
        child_bus = Bus(upstream.opaque, upstream.read, upstream.physical, upstream.write, action)
        return fn(C.byref(child_bus), base, initial, tags, result, final)
    return stacks.reference(case, saved, START, END, call,
                            result_type=prior.previous.dispatch.prior.parse.Result,
                            register_read=bank.read, pointer_action=io.pointer_action)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--historical", type=Path, default=prior.OUT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    out, co = args.output, args.output / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved NVMe queue-request PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[0x788A8, 0x788B4], [0x78574, 0x78654]]
    case["context_scope"] = "NVMe real format return, missing optional carveout and eight-page queue request"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    tag_path = args.historical / "C-v1/C.json.gz"
    tag_frame = load(tag_path)
    assert tag_frame["result"]["stop"] == io.f.base(case) + 0x6CEF0
    tags = tag_frame["final_state"]["known_mask"]
    assert tags & (3 << 29) == 3 << 29
    save(co / "saved-known-source.json", dict(source=str(tag_path), known_mask=tags,
         used_mask=3 << 29, FP_producer=hex(io.f.base(case) + 0x78358),
         LR_producer=hex(io.f.base(case) + 0x78570),
         spill=hex(io.f.base(case) + 0x7887C), saved_values_imported=False))
    for own, dest in ((False, out / "target.json.gz"), (True, co / "C.json.gz")):
        if own and args.targets_only:
            return
        if dest.exists():
            continue
        saved = load(args.parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
        assert (saved["result"]["stop"] if own else saved["stop"]) == io.f.base(case) + START
        branch = co if own else out / "original"
        branch.mkdir(parents=True, exist_ok=True)
        compressed(branch / "input-state.json.gz", saved)
        bank = owner.GuardedReads(saved)
        data = reference(case, saved, co, bank, tags) if own else io.original(
            case, saved, START, END, register_read=bank.read)
        if not own:
            data.update(status=4, strict=[[4, io.f.base(case) + END, io.f.base(case) + END, 0]])
        compressed(dest, prior.previous.dispatch.carry(saved, data, bank))
        print("C" if own else "original", len(data["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"]
    base, result, state = io.f.base(case), own["result"], own["final_state"]
    pending = result["pending"]
    assert result["status"] == 4 and not result["returned"] and result["stop"] == base + END
    assert pending["pc"] == base + 0x8D6C8 and pending["return_pc"] == base + 0x8D6CC
    assert pending["defined_argument_mask"] == 7 and state["x"][:3] == [10, 8, 2]
    assert pending["arguments"][:3] == target["frame"]["x"][:3] == [10, 8, 2]
    assert state["x"][30] == base + 0x8D6CC
    writes = [(pc - base, a, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, a, _, raw in own["accesses"] if mode == "w"]
    record, = [a - 0x10 for pc, a, v in writes if pc == 0x785D4 and v == 64]
    assert (0x785EC, record + 0x14, 0x11) in writes
    queue_bytes = [(a, v) for pc, a, v in writes if pc == 0x78608]
    assert queue_bytes == [(record + 0x1A + i, 0) for i in range(64)]
    assert [v for pc, _, v in writes if pc in (0x785F8, 0x785FC, 0x78600)] == [0, 0, 1]
    report.update(status="PASS", component="NVMe", record=hex(record), queue_entries=64,
                  queue_record_bytes=8 * 0x4000, allocation_kind=10, requested_pages=8, pool=2,
                  allocator_executed=False, MMIO_accesses=0, pending_allocator=hex(base + END),
                  optional_region="region-id-55", optional_region_present=False,
                  original_prefix_words_reexecuted=0,
                  isolated_template_lookup="isolated_template" in target, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], hex(result["stop"]), flush=True)


if __name__ == "__main__":
    main()
