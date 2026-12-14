"""Run 74FB8 through the I/O inventory on each live physical-main checkpoint."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import subprocess

import sptm_entry_slot_cpu_stacks_check as stacks
from vnode_reference_check import Bus, Call, U, compressed, load, save

ROOT = stacks.init.cpu.Q / "sptm-entry-slot-cpu"
PARENT, OUT = ROOT / "post-guard-controls/source", ROOT / "io-inventory"
START, END = 0x74FB8, 0x8A004
UNITS = ("cpu_page_allocate", "boot_allocate", "boot_restrict", "permissions_tlb",
         "page_permissions", "tlb_dispatch")


class Result(C.Structure):
    _fields_ = [("pending", Call)] + [(n, U) for n in (
        "stop missing width reads writes actions allocations rows q0_zeroed "
        "physical virtual_address last_metadata").split()] + [
        ("status", C.c_uint), ("returned", C.c_uint)]


def build(out, modules):
    here = Path(__file__).resolve().parent
    library = out / "reference.so"
    cmd = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared",
           "-fPIC", "-Wl,--no-undefined", *(str(here / f"sptm_{m}.c") for m in modules),
           "-o", str(library)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    save(out / "build.json", dict(command=cmd, returncode=proc.returncode,
                                  stdout=proc.stdout, stderr=proc.stderr))
    proc.check_returncode()
    return C.CDLL(str(library.resolve()))


def reference(case, saved, out):
    fn = build(out, ("io_inventory", *UNITS)).vm_sptm_io_inventory
    fn.argtypes = [C.POINTER(Bus), U, U, C.POINTER(stacks.serial.State), U,
                   C.POINTER(Result), C.POINTER(stacks.serial.State)]
    return stacks.reference(case, saved, START, END, fn, result_type=Result)


def inherit(saved, snapshot):
    # Downstream memory-only code carries forward the producer's software
    # register state, including separate host/guest control banks.
    assert saved["continuation_complete"] and saved["actual_main"]
    for key in ("post_guard", "guarded_slots", "control_slots", "source_pin",
                "control_initializers_admitted", "shared_software_register_model"):
        snapshot[key] = saved[key]
    snapshot.update(actual_main=True, old_guest_prefix_words_executed=0,
                    continuation_complete=not snapshot["strict"])
    return snapshot


def check(case, parent, target, own):
    base = stacks.f.base(case)
    assert not own["errors"], own["errors"][:2]
    summary = stacks.init.cpu.compare_state(target, own)
    result = own["result"]
    assert not result["status"] and result["stop"] == base + END
    assert (result["allocations"], result["rows"], result["q0_zeroed"]) == (21, 10, 1)
    assert target["frame"]["q"] == "00" * 16 + parent["frame"]["q"][32:]
    assert target["frame"]["sp"] == parent["frame"]["sp"] - 0xE0
    assert target["standard_pauth_keys"] == parent["standard_pauth_keys"]
    assert target["software_cpu_bank_after"] == parent["software_cpu_bank_after"]
    for key in ("post_guard", "guarded_slots", "control_slots"):
        assert target[key] == own[key] == parent[key]
    def writes(off):
        return [(address, int.from_bytes(bytes.fromhex(data), "little"))
                for op, pc, address, _, data in target["accesses"] if op == "w" and pc == base + off]

    kinds = [value for _, value in writes(0x87544)]
    counts = [value for _, value in writes(0x874DC)]
    published = writes(0x89F54)
    assert kinds == [1, 0x23] * 10 + [1]
    assert counts == list(range(counts[0], counts[0] + 21))
    # Kind 1 restricts a page and increments its reference count. Only
    # kind 0x23 uses the generic descriptor-selected permission writer.
    writers = [pc - base for op, pc, *_ in target["accesses"]
               if op == "w" and pc - base in (0x87908, 0x87820)]
    assert writers == [0x87908, 0x87820] * 10 + [0x87908]
    assert len(writes(0x87918)) == 11
    assert [addr for addr, _ in published] == [base + 0x592D8 + i * 8 for i in range(10)]
    assert len(set(value for _, value in published)) == 10
    assert all(value and value % 0x4000 == 0 for _, value in published)
    events = target["architecture_events"]
    assert sum(e["kind"] == 20 for e in events) == 21
    callers = [e["operand"] - base for e in events if e["pc"] == base + 0x87334]
    assert callers == [0x89F74, 0x89F84] * 10 + [0x89FF8]
    assert target["frame"]["x"][22] == target["frame"]["x"][26]
    return dict(summary, status="PASS", actual_main=True, original_prefix_words_reexecuted=0,
                pool_before=counts[0] - 1, pool_after=counts[-1], kinds=kinds,
                published=[hex(v) for _, v in published], wrapper=hex(target["frame"]["x"][22]),
                args=[hex(target["frame"]["x"][r]) for r in (25, 28)],
                control_initializers_admitted=True, native_boot_admission=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    source, out = args.parent, args.output
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved I/O inventory PASS")
        return
    case = load(source / "input.json.gz")
    case["helper_ranges"] += [[START, 0x74FC4], [0x89ED8, 0x8A008]]
    case["context_scope"] = "physical main after CPU.started, before defaults lookup"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert case == load(out / "input.json.gz")
    parent = load(source / "target.json.gz")
    tp, cp = out / "target.json.gz", co / "C.json.gz"
    if not tp.exists():
        target = stacks.original(case, parent, START, END)
        compressed(tp, inherit(parent, target))
        print("original", target["instructions"], hex(target["stop"]), flush=True)
    if not cp.exists():
        saved = load(source / "C-v1/C.json.gz")
        compressed(cp, inherit(saved, reference(case, saved, co)))
    summary = check(case, parent, load(tp), load(cp))
    save(co / "checks.json", summary)
    print("I/O inventory PASS", summary["instructions"], summary["accesses"],
          summary["mutable_bytes"], summary["pool_after"], flush=True)


if __name__ == "__main__":
    main()
