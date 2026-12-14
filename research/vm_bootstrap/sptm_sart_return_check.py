"""Finish the SART callback using its own retained signed caller frame."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

import sptm_sart_map_check as mapping
from sptm_entry_tables_check import walk
from vnode_reference_check import Bus, U, compressed, load, save

parse, io, stacks = mapping.parse, mapping.io, mapping.stacks
START, END = mapping.END, 0x8E570
OUT = parse.OUT.parent / "return"
CALLER = parse.sart.owner.OUT / "publish"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=mapping.OUT)
    parser.add_argument("--caller", type=Path, default=CALLER)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--source-reference", default="C-v2")
    args = parser.parse_args()
    out, co = args.output, args.output / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved SART callback return PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[START, 0x7A778]]
    case["context_scope"] = "SART record completion and actual callback return"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    for own, dest in ((False, out / "target.json.gz"), (True, co / "C.json.gz")):
        if own and args.targets_only:
            return
        if dest.exists():
            continue
        saved = load(args.parent / (f"{args.source_reference}/C.json.gz" if own else "target.json.gz"))
        pc = saved["result"]["stop"] if own else saved["stop"]
        assert pc == io.f.base(case) + START
        if own:
            caller = args.caller / "C-v1/C.json.gz"
            tags = load(caller)["final_state"]["known_mask"]
            save(co / "saved-known-source.json",
                 dict(source=str(caller), known_mask=tags, saved_values_imported=False))
            fn = io.inventory.build(co, ("sart_return",)).vm_sptm_sart_return_reference
            state = C.POINTER(stacks.serial.State)
            fn.argtypes = [C.POINTER(Bus), U, state, U, C.POINTER(parse.Result), state]

            def call(bus, base, entry, initial, boundary, result, final):
                return fn(bus, base, initial, tags, result, final)

            data = stacks.reference(case, saved, START, END, call, result_type=parse.Result)
        else:
            data = io.original(case, saved, START, END)
        data = io.carry(saved, data, saved["explicit_defaults_input_at_8A004"])
        if "isolated_template" in saved:
            data.update(actual_main=False, isolated_template=saved["isolated_template"],
                        isolated_lookup_only=True)
        compressed(dest, data)
        print("C" if own else "original", len(data["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    base = io.f.base(case)
    frame = load(args.parent / "target.json.gz")["frame"]
    writes = [(pc - base, va, int.from_bytes(bytes.fromhex(raw), "little"))
              for mode, pc, va, _, raw in own["accesses"] if mode == "w"]
    record = writes[0][1] - 0x118
    assert writes == [(0x7A72C, record + 0x118, frame["x"][0]),
                      (0x7A754, record + 0x128, base + 0xFBD8),
                      (0x7A758, record + 0x130, 0)]
    result = own["result"]
    assert result["returned"] and not result["value"] and result["stop"] == base + END
    assert target["frame"]["x"][0] == 0
    assert target["frame"]["sp"] == load(args.caller / "target.json.gz")["frame"]["sp"]
    event, = own["architecture_events"]
    assert event["kind"] == 18 and event["pc"] == base + 0x7A774 and event["value"] == base + END
    report.update(status="PASS", record=hex(record), mapping=hex(frame["x"][0]),
                  operations_table=hex(base + 0xFBD8), version=3, callback_status=0,
                  isolated_template_lookup="isolated_template" in target, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], report["record"], flush=True)


if __name__ == "__main__":
    main()
