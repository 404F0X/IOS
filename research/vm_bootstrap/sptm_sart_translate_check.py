"""Execute the DT bus-to-physical translation on both retained SART actors."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import struct

import sptm_sart_parse_check as parse
from research.sptm_startup_memory.device_tree import project_template
from vnode_reference_check import Bus, U, compressed, load, save

io, stacks = parse.io, parse.stacks
START, END = parse.END, 0x7A6E0
OUT = parse.OUT.parent / "translate"


def reference(case, saved, out):
    fn = io.inventory.build(out, ("sart_translate", "io_ranges", "debug_header")).vm_sptm_sart_translate_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(parse.Result), state]

    def call(bus, base, entry, initial, boundary, result, final):
        return fn(bus, base, initial, result, final)

    return stacks.reference(case, saved, START, END, call, result_type=parse.Result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=parse.OUT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--source-reference", default="C-v2")
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    out, co = args.output, args.output / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved SART translation PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[START, 0x8E928]]
    case["context_scope"] = "SART bus reg translated through DT root and arm-io"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    for own, dest, directory in ((False, out / "target.json.gz", out),
                                  (True, co / "C.json.gz", co)):
        if own and args.targets_only:
            return
        if dest.exists():
            continue
        filename = f"{args.source_reference}/C.json.gz" if own else "target.json.gz"
        saved = load(args.parent / filename)
        pc = saved["result"]["stop"] if own else saved["stop"]
        assert pc == io.f.base(case) + START
        data = reference(case, saved, directory) if own else io.original(case, saved, START, END)
        data = io.carry(saved, data, saved["explicit_defaults_input_at_8A004"])
        if "isolated_template" in saved:
            data.update(actual_main=False, isolated_template=saved["isolated_template"],
                        isolated_lookup_only=True)
        compressed(dest, data)
        print("C" if own else "original", len(data["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    template = io.TEMPLATE
    _, _, nodes = project_template(template.read_bytes())
    bus_address, size = struct.unpack("<QQ", nodes["/device-tree/arm-io/sart-ans"]["reg"])
    ranges = list(struct.iter_unpack("<QQQ", nodes["/device-tree/arm-io"]["ranges"]))
    index, physical = next((i, parent + bus_address - child)
                          for i, (child, parent, length) in enumerate(ranges)
                          if child <= bus_address and bus_address + size <= child + length)
    assert target["frame"]["x"][0] == physical == 0x485C50000
    assert own["result"]["returned"] and own["result"]["stop"] == io.f.base(case) + END
    returns = [e for e in own["architecture_events"] if e["kind"] == 18]
    assert returns[-1]["value"] == io.f.base(case) + END
    report.update(status="PASS", reg_bus_address=hex(bus_address), physical_address=hex(physical),
                  ranges_index=index, bytes=size, SIMD_comparison=False,
                  isolated_template_lookup="isolated_template" in target)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], hex(physical), flush=True)


if __name__ == "__main__":
    main()
