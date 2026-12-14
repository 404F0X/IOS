"""Authenticate the NVMe init callback and preserve its first real dependency."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import struct

import sptm_io_next_owner_check as previous
from research.sptm_startup_memory.device_tree import project_template
from vnode_reference_check import Bus, U, compressed, load, save

io, stacks, owner = previous.io, previous.stacks, previous.owner
START, END = previous.END, 0x6CEF0
OUT = previous.OUT / "nvme"


def reference(case, saved, out, bank):
    modules = ("nvme_initialize", "io_owner_first", "io_ranges", "debug_header", "sart_translate")
    fn = io.inventory.build(out, modules).vm_sptm_nvme_initialize_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(previous.dispatch.prior.parse.Result), state]
    def call(bus, base, entry, initial, boundary, result, final):
        return fn(bus, base, initial, result, final)
    return stacks.reference(case, saved, START, END, call,
                            result_type=previous.dispatch.prior.parse.Result,
                            register_read=bank.read, pointer_action=io.pointer_action)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=previous.OUT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    out, co = args.output, args.output / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved NVMe initialization-prefix PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[0x78338, 0x78574], [0x78874, 0x788A8]]
    case["context_scope"] = "actual NVMe BLRAA, record registration and DT prefix to real formatter"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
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
        data = reference(case, saved, co, bank) if own else io.original(
            case, saved, START, END, register_read=bank.read)
        if not own:
            data.update(status=4, strict=[[4, io.f.base(case) + END, io.f.base(case) + END, 0]])
        compressed(dest, previous.dispatch.carry(saved, data, bank))
        print("C" if own else "original", len(data["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"]
    base, state = io.f.base(case), own["final_state"]
    result = own["result"]
    assert result["status"] == 4 and not result["returned"] and result["stop"] == base + END
    pending = result["pending"]
    assert pending["pc"] == base + 0x788A4 and pending["return_pc"] == base + 0x788A8
    assert pending["defined_argument_mask"] == 0x3F
    assert pending["arguments"][:6] == state["x"][:6] == target["frame"]["x"][:6]
    assert state["x"][1:4] == [32, 0, 32] and state["x"][4] == base + 0x78AD
    assert state["x"][30] == base + 0x788A8
    callback, = [e for e in own["architecture_events"] if e["kind"] == 23]
    assert callback["value"] == base + 0x78338 and callback["return_pc"] == base + 0x8E570
    writes = [(pc - base, va, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, va, _, raw in own["accesses"] if mode == "w"]
    record, = [v for pc, a, v in writes if pc == 0x78380 and a == base + 0x58978]
    assert (0x8D864, record, 2) in writes and (0x8D868, record + 8, base + 0x7126) in writes
    assert (0x8D870, base + 0x59440, 1) in writes
    assert (0x78568, state["x"][5], 55) in writes
    _, _, nodes = project_template(io.TEMPLATE.read_bytes())
    ans = nodes["/device-tree/arm-io/ans"]
    assert state["x"][23:27] == [1, 0, 0, struct.unpack("<I", ans["nvme-queue-entries"])[0]]
    assert target["frame"]["q"][:32] == "00" * 16
    report.update(status="PASS", component="NVMe", record=hex(record), owner_index=2,
                  callback=hex(callback["value"]), callback_authenticated=True,
                  pending_formatter=hex(base + END), formatter_call=hex(base + 0x788A4),
                  format="region-id-%d", format_argument=55, MMIO_accesses=0,
                  original_prefix_words_reexecuted=0,
                  isolated_template_lookup="isolated_template" in target,
                  SIMD_comparison=False, Q0_zero_store_semantics=True)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], hex(result["stop"]), flush=True)


if __name__ == "__main__":
    main()
