"""Run the retained template's UAT owner and its authenticated DT prefix."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import sptm_nvme_dispatch_check as previous
from sptm_io_ranges_check import Result
from vnode_reference_check import Action, Bus, U, compressed, load, save

io, stacks, f = previous.io, previous.stacks, previous.f
owner, dispatch = previous.dispatch.owner, previous.dispatch
PARENT = previous.OUT / "next-owner"
OUT = PARENT / "uat"
START, CALLBACK, END = 0x8E4C0, 0x8E56C, 0x94A44
MODULES = ("uat_initialize", "io_owner", "io_owner_publish", "io_owner_first",
           "io_ranges", "debug_header", *io.inventory.UNITS)


def reference(case, saved, co, bank, *, callback):
    lib = io.inventory.build(co, MODULES)
    fn = lib.vm_sptm_uat_initialize_reference if callback else lib.vm_sptm_uat_owner_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(Result), state]
    def call(bus, base, entry, initial, boundary, result, final):
        upstream = C.cast(bus, C.POINTER(Bus)).contents
        @Action
        def action(opaque, kind, pc, operand, value):
            if not callback and kind == 17 and pc - base in (START, 0x8D674):
                live = C.cast(final, state).contents
                is_owner = pc == base + START
                expected_lr = base + (0x8A488 if is_owner else 0x8E54C)
                assert live.x[30] == expected_lr and live.sp == value[0]
                save(co / ("owner-entry-tags.json" if is_owner else "allocation-entry-tags.json"),
                     dict(entry=hex(pc), known_mask=live.known_mask,
                          LR_producer=hex(base + (0x8A484 if is_owner else 0x8E548)),
                          capture="own C live input at this UAT invocation's actual PACIBSP",
                          original_state_imported=False, saved_values_imported=False))
            return upstream.action(opaque, kind, pc, operand, value)
        child_bus = Bus(upstream.opaque, upstream.read, upstream.physical, upstream.write, action)
        return fn(C.byref(child_bus), base, initial, result, final)
    return stacks.reference(case, saved, CALLBACK if callback else START,
                            END if callback else CALLBACK, call, result_type=Result,
                            register_read=bank.read, pointer_action=io.pointer_action)


def bindings(out):
    firmware = Path("../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload")
    raw, cs = firmware.read_bytes(), Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    ranges = [(0x7139C, 0x714DC), (0x72024, 0x72100), (0x72288, 0x722A4)]
    save(out / "source.json", dict(file=str(firmware), offset_to_file=-0x4000,
         words=[[i.address, i.bytes.hex(), i.mnemonic, i.op_str]
                for lo, hi in ranges for i in cs.disasm(raw[lo - 0x4000:hi - 0x4000], lo)],
         strings={hex(a): raw[a - 0x4000:a - 0x4000 + 100].split(b"\0", 1)[0].decode()
                  for a in (0x5E52, 0x5E8D, 0x5EBD, 0x5ED4, 0x588B, 0x58A6)}))


def owner_stage(args):
    out, co = args.output / "owner", args.output / "owner/C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return out
    case = load(args.parent / "input.json.gz")
    case["context_scope"] = "this template's actual UAT owner3 request, page allocation and publication"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    base = f.base(case)
    for own, dest in ((False, out / "target.json.gz"), (True, co / "C.json.gz")):
        if dest.exists():
            continue
        saved = load(args.parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
        assert (saved["result"]["stop"] if own else saved["stop"]) == base + START
        frame = saved["final_state"] if own else saved["frame"]
        assert frame["x"][0:2] == [3, base + 0x5B6F0] and frame["x"][30] == base + 0x8A488
        branch = co if own else out / "original"
        branch.mkdir(parents=True, exist_ok=True)
        compressed(branch / "input-state.json.gz", saved)
        bank = owner.GuardedReads(saved)
        data = reference(case, saved, co, bank, callback=False) if own else stacks.original(
            case, saved, START, CALLBACK, register_read=bank.read)
        compressed(dest, dispatch.carry(saved, data, bank))
        print("owner C" if own else "owner original", len(data["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    assert not target["strict"] and not own["strict"]
    assert target["post_guard"] == own["post_guard"]
    assert own["result"]["stop"] == base + CALLBACK and own["result"]["pending"]["target"] == 0
    writes = [(pc - base, a, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, a, _, raw in own["accesses"] if mode == "w"]
    assert [v for pc, _, v in writes if pc == 0x87544] == [0xA]
    assert [v for pc, _, v in writes if pc == 0x8D6F4] == [3]
    info = previous.descriptor(case, own, 0x5B6F0)
    assert info["name"] == "uat" and info["record_count"] == 1 and info["record_stride"] == 0xB8
    assert own["final_state"]["x"][8] == int(info["signed_callback"], 16)
    assert own["final_state"]["x"][17] == 0xA51F
    own_source = load(args.parent / "C-v1/C.json.gz")["final_state"]
    assert load(co / "owner-entry-tags.json")["known_mask"] == own_source["known_mask"]
    report.update(status="PASS", component="uat", descriptor=info, owner_index=3,
                  callback_pending=True, callback_authenticated=False, MMIO_accesses=0,
                  isolated_template=True, actual_main=False,
                  original_prefix_words_reexecuted=0, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("owner matched", report["instructions"], report["accesses"], hex(base + CALLBACK), flush=True)
    return out


def initialize_stage(args, parent):
    out, co = args.output / "initialize", args.output / "initialize/C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return
    case = load(parent / "input.json.gz")
    case["helper_ranges"] += [[0x7139C, 0x714DC], [0x72024, 0x72100], [0x72288, 0x722A4]]
    case["context_scope"] = "actual authenticated UAT Global registration and sgx query to missing-property diagnostic"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    bindings(out)
    base = f.base(case)
    for own, dest in ((False, out / "target.json.gz"), (True, co / "C.json.gz")):
        if dest.exists():
            continue
        saved = load(parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
        assert (saved["result"]["stop"] if own else saved["stop"]) == base + CALLBACK
        branch = co if own else out / "original"
        branch.mkdir(parents=True, exist_ok=True)
        compressed(branch / "input-state.json.gz", saved)
        bank = owner.GuardedReads(saved)
        data = reference(case, saved, co, bank, callback=True) if own else io.original(
            case, saved, CALLBACK, END, register_read=bank.read)
        if not own:
            data.update(status=4, strict=[[4, base + END, base + END, 0]])
        compressed(dest, dispatch.carry(saved, data, bank))
        print("init C" if own else "init original", len(data["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"] and target["strict"] == own["strict"]
    result, state = own["result"], own["final_state"]
    assert result["status"] == 4 and result["stop"] == base + END and not result["returned"]
    pending = result["pending"]
    assert pending["pc"] == base + 0x722A0 and pending["return_pc"] == base + 0x722A4
    assert state["x"][30] == base + 0x722A4 and state["x"][0] == base + 0x588B
    assert state["x"][21] == base + 0x5EBD
    callback, = [event for event in own["architecture_events"] if event["kind"] == 23]
    assert callback["value"] == base + 0x7139C and callback["return_pc"] == base + 0x8E570
    writes = [(pc - base, a, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, a, _, raw in own["accesses"] if mode == "w"]
    record, = [v for pc, a, v in writes if pc == 0x713E4 and a == base + 0x593D8]
    assert (0x8D864, record, 3) in writes and (0x8D868, record + 8, base + 0x5E52) in writes
    assert [v for pc, _, v in writes if pc == 0x8D870] == [1]
    assert (0x72290, state["sp"] + 0x10, base + 0x5EBD) in writes
    assert (0x72294, state["sp"] + 8, 0xFFFFFFFF) in writes
    assert not any(pc == 0x7146C for pc, _, _ in writes)
    report.update(status="PASS_REAL_PENDING", component="uat", owner_index=3,
                  record=hex(record), callback=hex(callback["value"]), callback_authenticated=True,
                  queried_node="/arm-io/sgx", missing_property="gfx-shared-region-base",
                  property_result=0xFFFFFFFF, diagnostic_call=hex(base + 0x722A0), pending=pending,
                  MMIO_accesses=0, isolated_template=True, actual_main=False,
                  original_prefix_words_reexecuted=0, SIMD_comparison=False)
    save(co / "checks.json", report)
    save(args.output / "checks.json", dict(status="PASS_REAL_MISSING_PROPERTY",
         owner=str(parent), continuation=str(out), missing_property="gfx-shared-region-base",
         actual_pending=hex(base + END), isolated_template=True, actual_main=False,
         MMIO_accesses=0, old_original_scopes_reexecuted=0))
    print("init matched", report["instructions"], report["accesses"],
          "missing gfx-shared-region-base", hex(base + END), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    initialize_stage(args, owner_stage(args))


if __name__ == "__main__":
    main()
