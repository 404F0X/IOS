"""Continue SART property parsing from the saved version result."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

import sptm_io_sart_check as sart
from sptm_io_ranges_check import Result
from vnode_reference_check import Bus, U, compressed, load, save

io, stacks = sart.io, sart.stacks
START, END = sart.VERSION, 0x8E674
OUT = sart.OUT / "reg"


def reference(case, saved, out, start=START, end=END):
    fn = io.inventory.build(out, ("sart_parse", "io_ranges", "debug_header")).vm_sptm_sart_parse_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, U, state, U, C.POINTER(Result), state]
    fn.restype = C.c_int
    def call(bus, base, entry, initial, boundary, result, final):
        return fn(bus, base, entry, initial, 0, result, final)

    return stacks.reference(case, saved, start, end, call, result_type=Result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=sart.OUT / "version")
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-name", default="C-v2")
    parser.add_argument("--source-reference", default="C-v1")
    parser.add_argument("--after-translation", action="store_true")
    args = parser.parse_args()
    out, co = args.output, args.output / args.reference_name
    start, end = (0x7A6E0, 0x8D8F8) if args.after_translation else (START, END)
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved SART reg PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[START, 0x7A728], [0x7A794, 0x7A7F4]]
    case["context_scope"] = "SART reg property and actual address translation call"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    for own, dest, directory in ((False, out / "target.json.gz", out),
                                  (True, co / "C.json.gz", co)):
        if own and args.targets_only:
            return
        if dest.exists():
            continue
        saved = load(args.parent / (f"{args.source_reference}/C.json.gz" if own else "target.json.gz"))
        pc = saved["result"]["stop"] if own else saved["stop"]
        assert pc == io.f.base(case) + start
        if own:
            data = reference(case, saved, directory, start, end)
        else:
            data = io.original(case, saved, start, end)
            data.update(status=4, strict=[[4, data["stop"], data["stop"], 0]])
        data = io.carry(saved, data, saved["explicit_defaults_input_at_8A004"])
        if "isolated_template" in saved:
            data.update(actual_main=False, isolated_template=saved["isolated_template"],
                        isolated_lookup_only=True)
        compressed(dest, data)
        print("C" if own else "original", len(data["accesses"]),
              data.get("result", {}).get("status", data.get("status")), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    base, frame = io.f.base(case), target["frame"]
    pending = own["result"]["pending"]
    call_pc = 0x7A724 if args.after_translation else 0x7A6DC
    assert pending["pc"] == base + call_pc and pending["return_pc"] == base + call_pc + 4
    assert pending["target"] == frame["pc"] == base + end
    assert pending["arguments"][:3] == frame["x"][:3]

    def values(pc, op):
        return [(va, int.from_bytes(bytes.fromhex(raw), "little"))
                for mode, site, va, _, raw in own["accesses"]
                if site == base + pc and mode == op]

    if args.after_translation:
        assert frame["x"][:3] == [0x485C50000, 3, 0]
        assert values(0x7A714, "w") == [(base + 0x589A8, 1)]
        details = dict(physical_address=hex(frame["x"][0]), pages=frame["x"][1],
                       mapping_pending=True, exclusive_bounds_present=False)
    else:
        assert frame["x"][1:3] == [0x285C50000, 0xC000]
        assert values(0x7A6AC, "r")[0][1] == 16
        record = values(0x7A6C0, "r")[0][1]
        assert values(0x7A6C4, "w") == [(record + 0x120, 0xC000)]
        details = dict(reg_bus_address=hex(frame["x"][1]), bytes=frame["x"][2],
                       record=hex(record), translation_pending=True)
    report.update(status="PASS", **details,
                  isolated_template_lookup="isolated_template" in target, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], details, flush=True)


if __name__ == "__main__":
    main()
