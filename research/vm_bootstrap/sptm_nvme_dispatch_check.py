"""Return the retained NVMe owner, then select its next actual descriptor."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import sptm_nvme_ring_initialize_check as prior
import sptm_sart_dispatch_check as dispatch
from sptm_entry_tables_check import walk
from sptm_io_ranges_check import Result
from vnode_reference_check import Action, Bus, U, compressed, load, save

io, stacks, f, A = dispatch.io, dispatch.stacks, dispatch.f, dispatch.A
START, END, NEXT = 0x8E570, 0x8A408, 0x8E4C0
OUT = prior.OUT.parent / "dispatch"
MODULES = ("nvme_dispatch", "sart_dispatch", "io_ranges", "debug_header")


def original(case, saved, start, end, bank):
    d = stacks.restore(case, saved, start)
    cpu, base = d.cpu, f.base(case)
    rows, paths, events = [], [], []
    stacks.live.track_memory(d, rows, paths)
    try:
        while (pc := cpu.reg_read(A.UC_ARM64_REG_PC)) != base + end:
            assert len(d.pac_fetches) < 250000 and pc in d.main_words, hex(pc - base)
            op, _ = d.main_decoded[pc]
            if op == "mrs":
                events.append(bank.read(d, pc, int.from_bytes(d.main_words[pc], "little")))
                continue
            if op in dispatch.AUTH:
                kind = dispatch.AUTH[op]
                first = 30 if kind in (17, 18) else 16 if kind == 21 else 1
                operand = cpu.reg_read(f.rid(first))
                modifier = cpu.reg_read(A.UC_ARM64_REG_SP) if first == 30 else 0
            cpu.emu_start(pc, 0, count=1)
            if op in dispatch.AUTH:
                value = cpu.reg_read(A.UC_ARM64_REG_PC if kind == 18 else f.rid(first))
                events.append(stacks.dt.event(d, pc, kind, operand, modifier, value))
        frame = stacks.live.cpu_frame(cpu)
        data = stacks.snapshot(d, saved, rows, paths, events, frame["nzcv"])
        data.update(frame=frame, stop=pc, status=0, strict=[], instructions=len(d.pac_fetches))
        return data
    finally:
        d.main_reader.close()


def reference(case, saved, co, start, bank, tags=None):
    lib = io.inventory.build(co, MODULES)
    state = C.POINTER(stacks.serial.State)
    if tags is not None:
        fn = lib.vm_sptm_nvme_dispatch_reference
        fn.argtypes = [C.POINTER(Bus), U, state, U, C.POINTER(Result), state]
    else:
        fn = lib.vm_sptm_nvme_next_owner_reference
        fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(Result), state]
    d = stacks.restore(case, saved, start)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, value):
        try:
            modifier = value[0]
            if kind == 12:
                event = bank.read(d, pc, operand)
            elif kind in (21, 24):
                event = dispatch.pointer_step(d, pc, kind, operand, modifier)
            else:
                result = stacks.dt.pauth_step(d, kind, pc, operand, modifier)
                event = stacks.dt.event(d, pc, kind, operand, modifier, result)
            events.append(event)
            value[0] = event["value"]
            return 1
        except Exception as exc:
            errors.append([hex(pc), repr(exc)])
            return 0

    bus = stacks.live.data_bus(d, rows, paths, errors, action)
    initial = stacks.live.regions.state_from(saved["final_state"], stacks.serial.State)
    result, final = Result(), stacks.serial.State()
    try:
        arguments = [C.byref(bus), f.base(case), C.byref(initial)]
        if tags is not None:
            arguments.append(tags)
        status = fn(*arguments, C.byref(result), C.byref(final))
        data = stacks.snapshot(d, saved, rows, paths, events, final.nzcv)
        dump = f.main.image.vr.pl.serial
        data.update(result=dump(result), final_state=dump(final), errors=errors,
                    strict=[[status, result.stop, result.missing, result.width]] if status else [],
                    original_state_imported=False)
        return data
    finally:
        d.main_reader.close()


def descriptor(case, saved, offset):
    reader = stacks.init.cpu.backing(case, saved)
    base, root = f.base(case), saved["software_cpu_bank_after"]["ttbr1_el1"]
    def read(address, width):
        physical, _ = walk(reader, root, address)
        assert physical is not None and width <= 0x4000 - (physical & 0x3fff)
        return reader.read(physical, width)
    try:
        fields = struct.unpack("<9Q", read(base + offset, 0x48))
        name = read(fields[0], 32).split(b"\0", 1)[0].decode()
        return dict(address=hex(base + offset), name=name, signed_callback=hex(fields[1]),
                    runtime_index=fields[4], record_count=fields[7], record_stride=fields[8],
                    callback_authenticated=False)
    finally:
        reader.close()


def bindings(out):
    firmware = Path("../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload")
    raw, cs = firmware.read_bytes(), Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    ranges = [(START, 0x8E600), (0x8ED24, 0x8EDB8), (0x8EE18, 0x8EE20),
              (END, 0x8A498), (0x8AE04, 0x8AE34), (0x8AE94, 0x8AEB4)]
    save(out / "source.json", dict(file=str(firmware), offset_to_file=-0x4000,
         words=[[i.address, raw[i.address - 0x4000:i.address - 0x3ffc].hex(),
                 i.mnemonic, i.op_str] for lo, hi in ranges
                for i in cs.disasm(raw[lo - 0x4000:hi - 0x4000], lo)],
         owner_call=dict(pc=hex(0x8A404), target=hex(0x8E4C0), real_return=hex(END))))


def continuation(args, parent):
    out, co = args.output / "next-owner", args.output / "next-owner/C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return out
    case = load(parent / "input.json.gz")
    case["helper_ranges"] += [[END, 0x8A498], [0x8AE04, 0x8AE34], [0x8AE94, 0x8AEB4]]
    case["context_scope"] = "actual main after NVMe owner: chosen/gpu-iouat to next owner or real diagnostic"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    bindings(out)
    own_path, target_path = co / "C.json.gz", out / "target.json.gz"
    if not own_path.exists():
        saved = load(parent / "C-v1/C.json.gz")
        assert saved["result"]["stop"] == f.base(case) + END
        compressed(co / "input-state.json.gz", saved)
        bank = dispatch.Reads(saved)
        data = reference(case, saved, co, END, bank)
        compressed(own_path, dispatch.carry(saved, data, bank))
        print("next C", len(data["accesses"]), hex(data["result"]["stop"]), flush=True)
    own = load(own_path)
    assert not own["errors"], own["errors"][:2]
    base, result = f.base(case), own["result"]
    assert result["status"] == 4 and result["pending"]["target"] == result["stop"], result
    end = result["stop"] - base
    assert end in (NEXT, 0x94A44, 0x94A84), result
    assert result["pending"]["return_pc"] == result["pending"]["pc"] + 4
    if not target_path.exists():
        saved = load(parent / "target.json.gz")
        assert saved["stop"] == base + END
        (out / "original").mkdir(exist_ok=True)
        compressed(out / "original/input-state.json.gz", saved)
        bank = dispatch.Reads(saved)
        data = original(case, saved, END, end, bank)
        data.update(status=4, strict=[[4, base + end, base + end, 0]])
        compressed(target_path, dispatch.carry(saved, data, bank))
        print("next original", len(data["accesses"]), flush=True)
    target = load(target_path)
    report = stacks.init.cpu.compare_state(target, own)
    assert target["post_guard"] == own["post_guard"]
    assert target["strict"] == own["strict"]
    for n in range(8):
        if result["pending"]["defined_argument_mask"] >> n & 1:
            assert result["pending"]["arguments"][n] == target["frame"]["x"][n]
    assert own["final_state"]["x"][30] == target["frame"]["x"][30] == result["pending"]["return_pc"]
    if end == NEXT:
        pc, argument = result["pending"]["pc"] - base, own["final_state"]["x"][0:2]
        expected = {0x8A484: (3, 0x5B6F0, "uat"), 0x8A494: (5, 0x5B478, "t8110dart")}
        index, offset, component = expected[pc]
        assert argument == target["frame"]["x"][0:2] == [index, base + offset]
        info = descriptor(case, own, offset)
        assert info == descriptor(case, target, offset) and info["name"] == component
        save(co / "descriptor.json", info)
        report.update(component=component, descriptor=info, missing_input=None)
    else:
        dependencies = {0x8AE18: "DT wrapper", 0x8AE30: "/chosen",
                        0x8AEB0: "/chosen/gpu-iouat property size=4"}
        missing = dependencies[result["pending"]["pc"] - base]
        report.update(component="main DT diagnostic", missing_input=missing)
    report.update(status="PASS_REAL_PENDING", pending=result["pending"], MMIO_accesses=0,
                  isolated_template="isolated_template" in target,
                  actual_main=target.get("actual_main", False),
                  original_prefix_words_reexecuted=0, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("next matched", report["instructions"], report["accesses"], report["component"],
          hex(result["stop"]), flush=True)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=prior.OUT)
    parser.add_argument("--tags", type=Path,
                        default=prior.OUT.parent.parent / "C-v2/owner-call-entry-tags.json")
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--return-only", action="store_true",
                        help="stop at the actual8A408 return, before further DT queries")
    args = parser.parse_args()
    out, co = args.output, args.output / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if not (co / "checks.json").exists():
        case = load(args.parent / "input.json.gz")
        case["helper_ranges"] += [[START, 0x8E600], [0x8ED24, 0x8EDB8], [0x8EE18, 0x8EE20]]
        case["context_scope"] = "NVMe owner runtime-dispatch registration and actual RETAB8A408"
        if not (out / "input.json.gz").exists():
            compressed(out / "input.json.gz", case)
        assert case == load(out / "input.json.gz")
        bindings(out)
        tags = load(args.tags)
        assert tags["entry"] == hex(f.base(case) + 0x8E4C0)
        assert tags["LR_producer"] == hex(f.base(case) + 0x8A404)
        assert not tags["original_state_imported"] and not tags["saved_values_imported"]
        save(co / "saved-known-source.json", dict(tags, source=str(args.tags)))
        for own, dest in ((False, out / "target.json.gz"), (True, co / "C.json.gz")):
            if dest.exists():
                continue
            saved = load(args.parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
            assert (saved["result"]["stop"] if own else saved["stop"]) == f.base(case) + START
            branch = co if own else out / "original"
            branch.mkdir(parents=True, exist_ok=True)
            compressed(branch / "input-state.json.gz", saved)
            bank = dispatch.Reads(saved)
            data = reference(case, saved, co, START, bank, tags["known_mask"]) if own else original(
                case, saved, START, END, bank)
            compressed(dest, dispatch.carry(saved, data, bank))
            print("C" if own else "original", len(data["accesses"]), flush=True)
        target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
        assert not own["errors"], own["errors"][:2]
        report = stacks.init.cpu.compare_state(target, own)
        assert target["post_guard"] == own["post_guard"]
        assert not own["strict"] and not target["strict"]
        base, result = f.base(case), own["result"]
        assert result["returned"] and result["stop"] == base + END
        events = own["architecture_events"]
        assert sum(e["kind"] == 21 for e in events) == sum(e["kind"] == 24 for e in events) == 1
        assert [e["value"] for e in events if e["kind"] == 24] == [base + 0x8EFC8]
        writes = [(pc - base, a, int.from_bytes(bytes.fromhex(raw), "little"))
                  for mode, pc, a, _, raw in own["accesses"] if mode == "w"]
        registrations = [(a, value) for pc, a, value in writes if pc == 0x8EDA8]
        assert len(registrations) == 2 and registrations[0][1] == base + 0x8EFC8
        assert registrations[1] == (registrations[0][0] + 8, 2)
        assert [value for pc, _, value in writes if pc == 0x8E5DC] == [8]
        assert [e["value"] for e in events if e["kind"] == 18][-1] == base + END
        info = descriptor(case, own, 0x5B670)
        assert info["name"] == "NVMe" and info["runtime_index"] == 6
        report.update(status="PASS", component="NVMe", dispatcher=hex(base + 0x8EFC8),
                      publications=registrations, runtime_index=6, owner_context_after=8,
                      real_caller_return=hex(base + END), signed_return_preserved=True,
                      isolated_template="isolated_template" in target,
                      actual_main=target.get("actual_main", False), MMIO_accesses=0,
                      original_prefix_words_reexecuted=0, SIMD_comparison=False)
        save(co / "checks.json", report)
        print("matched", report["instructions"], report["accesses"], hex(result["stop"]), flush=True)
    if not args.return_only:
        continuation(args, out)


if __name__ == "__main__":
    main()
