"""Run the next real main descriptor to NVMe's unexecuted initialization call."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import struct

import sptm_sart_dispatch_check as dispatch
from sptm_entry_tables_check import walk
from vnode_reference_check import Action, Bus, U, compressed, load, save

io, stacks, owner = dispatch.io, dispatch.stacks, dispatch.owner
START, END = 0x8A3F8, 0x8E56C
OUT = owner.OUT / "next-owner"


def descriptor(case, saved):
    reader = stacks.init.cpu.backing(case, saved)
    base, root = io.f.base(case), saved["software_cpu_bank_after"]["ttbr1_el1"]
    def read(va, n):
        pa, _ = walk(reader, root, va)
        assert pa is not None and n <= 0x4000 - (pa & 0x3fff)
        return reader.read(pa, n)
    try:
        address = base + 0x5B670
        fields = struct.unpack("<9Q", read(address, 0x48))
        name = read(fields[0], 5)
        assert name == b"NVMe\0" and fields[7:] == (1, 0x7C0)
        return dict(address=hex(address), name="NVMe", name_address=hex(fields[0]),
                    signed_callback=hex(fields[1]), runtime_index=fields[4],
                    record_count=fields[7], record_stride=fields[8],
                    callback_identified_from_raw_chain=hex(base + 0x78338),
                    callback_authenticated=False)
    finally:
        reader.close()


def reference(case, saved, co, bank):
    modules = ("io_next_owner", "io_owner", "io_owner_publish", *io.inventory.UNITS)
    fn = io.inventory.build(co, modules).vm_sptm_io_next_owner_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(dispatch.prior.parse.Result), state]
    def call(bus, base, entry, initial, boundary, result, final):
        upstream = C.cast(bus, C.POINTER(Bus)).contents
        @Action
        def action(opaque, kind, pc, operand, value):
            if kind == 17 and pc == base + 0x8E4C0:
                live = C.cast(final, state).contents
                assert live.x[30] == base + 0x8A408 and live.sp == value[0]
                save(co / "owner-call-entry-tags.json", dict(entry=hex(pc),
                     known_mask=live.known_mask, LR_producer=hex(base + 0x8A404),
                     capture="own C live input at actual NVMe owner PACIBSP callback",
                     original_state_imported=False, saved_values_imported=False))
            return upstream.action(opaque, kind, pc, operand, value)
        child_bus = Bus(upstream.opaque, upstream.read, upstream.physical, upstream.write, action)
        return fn(C.byref(child_bus), base, initial, result, final)
    return stacks.reference(case, saved, START, END, call,
                            result_type=dispatch.prior.parse.Result,
                            register_read=bank.read, pointer_action=io.pointer_action)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=dispatch.OUT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--reference-name", default="C-v1")
    args = parser.parse_args()
    out, co = args.output, args.output / args.reference_name
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved NVMe next-owner PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[START, 0x8A408]]
    case["context_scope"] = "next actual main descriptor: NVMe owner allocation to callback boundary"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    for own, dest in ((False, out / "target.json.gz"), (True, co / "C.json.gz")):
        if dest.exists():
            continue
        saved = load(args.parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
        assert (saved["result"]["stop"] if own else saved["stop"]) == io.f.base(case) + START
        branch = co if own else out / "original"
        branch.mkdir(parents=True, exist_ok=True)
        compressed(branch / "input-state.json.gz", saved)
        save(branch / "descriptor.json", descriptor(case, saved))
        bank = owner.GuardedReads(saved)
        data = reference(case, saved, co, bank) if own else stacks.original(
            case, saved, START, END, register_read=bank.read)
        compressed(dest, dispatch.carry(saved, data, bank))
        print("C" if own else "original", len(data["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"]
    base = io.f.base(case)
    assert own["result"]["stop"] == base + END and not own["result"]["returned"]
    assert not target["strict"] and not own["strict"]
    info = load(co / "descriptor.json")
    assert info == load(out / "original/descriptor.json")
    assert own["final_state"]["x"][8] == int(info["signed_callback"], 16)
    assert target["frame"]["x"][17] == own["final_state"]["x"][17] == 0xA51F
    writes = [(pc - base, va, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, va, _, raw in own["accesses"] if mode == "w"]
    slot = base + 0x593E8 + 2 * 32
    assert (0x8E514, slot + 8, base + 0x5B670) in writes
    assert (0x8E554, slot + 24, 0) in writes
    published, = [(a, v) for pc, a, v in writes if pc == 0x8E550]
    assert published == (slot + 16, target["frame"]["x"][0])
    report.update(status="PASS", component="NVMe", descriptor=info,
                  owner_index=2, owner_virtual=hex(published[1]),
                  callback_pending=True, callback_executed=False, MMIO_accesses=0,
                  missing_input=None, original_prefix_words_reexecuted=0,
                  isolated_template_lookup="isolated_template" in target,
                  SIMD_comparison=False)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], info["name"],
          hex(own["result"]["stop"]), flush=True)


if __name__ == "__main__":
    main()
