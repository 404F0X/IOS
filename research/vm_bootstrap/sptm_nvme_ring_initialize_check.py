"""Finish the retained NVMe init callback from its real one-page request."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

import sptm_nvme_queue_publish_check as prior
from sptm_entry_tables_check import walk
from sptm_io_ranges_check import Result
from vnode_reference_check import Bus, U, compressed, load, save

io, stacks = prior.io, prior.stacks
START, END = 0x87334, 0x8E570
OUT = prior.OUT.parent / "ring-initialize"


def reference(case, saved, co, queue_tags, nvme_tags):
    modules = ("nvme_ring_initialize", "io_owner_publish", *io.inventory.UNITS)
    fn = io.inventory.build(co, modules).vm_sptm_nvme_ring_initialize_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, U, U, C.POINTER(Result), state]
    def call(bus, base, entry, initial, boundary, result, final):
        return fn(bus, base, initial, queue_tags, nvme_tags, result, final)
    return stacks.reference(case, saved, START, END, call, result_type=Result,
                            pointer_action=io.pointer_action)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=prior.OUT)
    parser.add_argument("--queue-tags", type=Path, default=prior.OUT / "C-v2/queue-call-entry-tags.json")
    parser.add_argument("--nvme-caller", type=Path, default=prior.OUT.parent.parent)
    parser.add_argument("--source-reference", default="C-v2")
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    out, co = args.output, args.output / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved NVMe ring-initialization PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[0x78710, 0x78774]]
    case["context_scope"] = "NVMe final one-page ring allocation, pointers, guard and actual init return"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    queue_source = load(args.queue_tags)
    assert queue_source["entry"] == hex(io.f.base(case) + 0x8D674)
    assert queue_source["LR_producer"] == hex(io.f.base(case) + 0x7870C)
    nvme_path = args.nvme_caller / "C-v1/C.json.gz"
    nvme_caller = load(nvme_path)
    assert nvme_caller["result"]["stop"] == io.f.base(case) + 0x8E56C
    queue_tags = queue_source["known_mask"]
    # The real8E56C BLRAA produced the callback LR before its first PACIBSP.
    nvme_tags = nvme_caller["final_state"]["known_mask"] | (1 << 30)
    save(co / "saved-known-sources.json", dict(queue=dict(queue_source, source=str(args.queue_tags)),
         nvme=dict(source=str(nvme_path), known_mask=nvme_tags,
                   LR_producer=hex(io.f.base(case) + 0x8E56C)), saved_values_imported=False))
    for own, dest in ((False, out / "target.json.gz"), (True, co / "C.json.gz")):
        if own and args.targets_only:
            return
        if dest.exists():
            continue
        saved = load(args.parent / (f"{args.source_reference}/C.json.gz" if own else "target.json.gz"))
        assert (saved["result"]["stop"] if own else saved["stop"]) == io.f.base(case) + START
        branch = co if own else out / "original"
        branch.mkdir(parents=True, exist_ok=True)
        compressed(branch / "input-state.json.gz", saved)
        data = reference(case, saved, co, queue_tags, nvme_tags) if own else stacks.original(
            case, saved, START, END)
        data = prior.prior.prior.previous.dispatch.carry(saved, data, prior.owner.GuardedReads(saved))
        compressed(dest, data)
        print("C" if own else "original", len(data["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"]
    base, result = io.f.base(case), own["result"]
    assert result["returned"] and result["status"] == 0 and result["value"] == 0
    assert result["stop"] == base + END and result["pending"]["target"] == 0
    assert own["final_state"]["x"][0] == target["frame"]["x"][0] == 0
    before = load(args.nvme_caller / "target.json.gz")["frame"]
    assert target["frame"]["sp"] == before["sp"] and own["final_state"]["nzcv"] == 6
    writes = [(pc - base, a, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, a, _, raw in own["accesses"] if mode == "w"]
    owners = [(a, v) for pc, a, v in writes if pc == 0x8D6F4]
    assert len(owners) == 1 and owners[0][1] == 2
    buffers = [(a, v) for pc, a, v in writes if pc == 0x7871C]
    assert len(buffers) == 2 and buffers[1] == (buffers[0][0] + 8, buffers[0][1] + 0x2000)
    assert not any(pc == 0x78734 for pc, _, _ in writes)
    returns = [event["value"] for event in own["architecture_events"] if event["kind"] == 18]
    assert returns[-2:] == [base + 0x78710, base + END]
    for saved in (target, own):
        reader = stacks.init.cpu.backing(case, saved)
        try:
            physical, _ = walk(reader, saved["software_cpu_bank_after"]["ttbr1_el1"], buffers[0][1])
            assert physical == 0x3009290000
        finally:
            reader.close()
    report.update(status="PASS", component="NVMe", init_callback_returned=True,
                  callback_status=0, owner_index=2, ring_physical="0x3009290000",
                  ring_virtual=hex(buffers[0][1]), buffer_head=hex(buffers[0][1]),
                  buffer_tail=hex(buffers[1][1]), signed_return_preserved=True,
                  MMIO_accesses=0, original_prefix_words_reexecuted=0,
                  isolated_template_lookup="isolated_template" in target, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], hex(result["stop"]), flush=True)


if __name__ == "__main__":
    main()
