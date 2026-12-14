"""Look up the SART mapping produced by the original 88-range publisher."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path

import sptm_sart_translate_check as translate
from sptm_entry_tables_check import walk
from vnode_reference_check import Bus, U, compressed, load, save

parse, io, stacks = translate.parse, translate.io, translate.stacks
owner = parse.sart.owner
START, END = 0x8D8F8, 0x7A728
OUT = parse.OUT.parent / "map"
PARENT = parse.OUT.parent / "map-request"


def reference(case, saved, out, bank):
    fn = io.inventory.build(out, ("sart_map", "qsort")).vm_sptm_sart_map_reference
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(parse.Result), state]

    def call(bus, base, entry, initial, boundary, result, final):
        return fn(bus, base, initial, result, final)

    return stacks.reference(case, saved, START, END, call, result_type=parse.Result,
                            register_read=bank.read, pointer_action=io.pointer_action)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-name", default="C-v2")
    args = parser.parse_args()
    out, co = args.output, args.output / args.reference_name
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved SART mapping lookup PASS")
        return
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[START, 0x8DD0C], [0x6CF54, 0x6D014]]
    case["context_scope"] = "SART lookup of the 88-row producer's existing mapping"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    for own, dest, directory in ((False, out / "target.json.gz", out),
                                  (True, co / "C.json.gz", co)):
        if own and args.targets_only:
            return
        if dest.exists():
            continue
        saved = load(args.parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
        pc = saved["result"]["stop"] if own else saved["stop"]
        assert pc == io.f.base(case) + START
        bank = owner.GuardedReads(saved)
        data = (reference(case, saved, directory, bank) if own else
                io.original(case, saved, START, END, register_read=bank.read))
        data = bank.carry(data)
        if "isolated_template" in saved:
            data.update(actual_main=False, isolated_template=saved["isolated_template"],
                        isolated_lookup_only=True)
        compressed(dest, data)
        print("C" if own else "original", len(data["accesses"]), flush=True)
    target, own = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    base, frame = io.f.base(case), target["frame"]
    assert own["result"]["returned"] and own["result"]["stop"] == base + END
    assert target["post_guard"] == own["post_guard"]
    changes = [(va, int.from_bytes(bytes.fromhex(raw), "little"))
               for mode, pc, va, _, raw in own["accesses"]
               if mode == "w" and pc == base + 0x8DAB0]
    assert len(changes) == 1 and changes[0][1] == 1
    events = own["architecture_events"]
    callbacks = [e for e in events if e["kind"] == 23]
    assert callbacks and all(e["value"] == base + 0x86660 for e in callbacks)
    assert all(e["pc"] == base + 0x6CFB8 and e["modifier"] == 0xE4FE for e in callbacks)
    for actor in (target, own):
        reader = stacks.init.cpu.backing(case, actor)
        try:
            root = actor["software_cpu_bank_after"]["ttbr1_el1"]
            for i in range(3):
                pa, _ = walk(reader, root, frame["x"][0] + i * 0x4000)
                assert pa == 0x485C50000 + i * 0x4000
        finally:
            reader.close()
    report.update(status="PASS", pages=3, physical_address="0x485c50000",
                  virtual_address=hex(frame["x"][0]), owner=1,
                  record=hex(changes[0][0] - 14), comparisons=len(callbacks),
                  isolated_template_lookup="isolated_template" in target, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"],
          report["virtual_address"], report["comparisons"], flush=True)


if __name__ == "__main__":
    main()
