"""CPU0 initialization from the live resource return and its region inventory."""

import argparse
import ctypes as C
from pathlib import Path

import sptm_entry_slot_cpu_check as cpu
from vnode_reference_check import compressed, load, save

SOURCE = cpu.OUTPUT / "j717ap-cpus/reservation/permissions/serial-cpu/cpu-resource-return"
START, RETURN, FALLBACK = 0x896B8, 0x896C0, 0x89E0C


class InitResult(C.Structure):
    _fields_ = cpu.Result._fields_ + [
        ("q0_valid", cpu.U),
        ("q0", cpu.U * 2),
        ("rows", cpu.U),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=SOURCE)
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    source = args.parent
    out = source.parent / "cpu-init"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print(load(co / "checks.json"))
        return
    case = load(source / "input.json.gz")
    case["helper_ranges"] += [[START, RETURN], [0x89D5C, 0x89ED8]]
    case["context_scope"] = "same boot stack after CPU resource publication"
    base = cpu.f.base(case)
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    before = load(source / "target.json.gz")
    tp = out / "target.json.gz"
    if not tp.exists():
        compressed(tp, cpu.original(case, before, START, (RETURN, FALLBACK)))
    t = load(tp)
    print("CPU init", hex(t["stop"] - base), t["instructions"], len(t["accesses"]), flush=True)
    if args.targets_only:
        return
    cp = co / "C.json.gz"
    if not cp.exists():
        saved = load(source / "C-v2/C.json.gz")
        run = cpu.build(co, initializer=True)
        domain = cpu.restore(case, saved, START)
        own = cpu.reference(case, saved, run, domain, START, InitResult())
        compressed(cp, own)
    own = load(cp)
    summary = cpu.compare_state(t, own)
    r = own["result"]
    assert r["stop"] == base + RETURN and r["status"] == 0
    assert r["record"] == base + 0x9C030 and r["cpu_id"] == 0
    assert t["frame"]["sp"] == before["frame"]["sp"]
    q0 = b"".join(v.to_bytes(8, "little") for v in r["q0"])
    assert r["q0_valid"] and t["frame"]["q"] == q0.hex() + before["frame"]["q"][32:]
    record = r["record"]
    writes = {
        pc - base: (va, n, int.from_bytes(bytes.fromhex(raw), "little"))
        for mode, pc, va, n, raw in own["accesses"]
        if mode == "w"
    }
    assert writes[0x89D9C] == (record + 0x410, 1, 0)
    assert writes[0x89DA0] == (record + 0x438, 1, 0)
    assert writes[0x89E18] == (record + 0xE38, 8, own["final_state"]["x"][0])
    assert writes[0x89E34] == (record + 0xE30, 8, r["q0"][1])
    assert writes[0x89E3C] == (record + 0xE28, 8, r["q0"][0])
    atom = [row for row in own["accesses"] if row[1] == base + 0x89E64]
    assert [(m, va, n) for m, _, va, n, _ in atom] == [
        ("r", base + 0xA53F2, 2),
        ("w", base + 0xA53F2, 2),
    ]
    old, new = [int.from_bytes(bytes.fromhex(row[4]), "little") for row in atom]
    bit = 1 << ((case["pauth_mpidr"] >> 8) & 31)
    assert new == (old | bit) & 0xFFFF
    assert writes[0x89E70] == (record + 2, 1, int(not (old & bit)))
    summary.update(
        status="PASS_BOOT_CPU_INITIALIZED",
        cpu=hex(record),
        arena=hex(writes[0x89E18][2]),
        cluster_mask=[old, new],
        first_in_cluster=writes[0x89E70][2],
        q0=q0.hex(),
        boot_stack=hex(t["frame"]["sp"]),
        region_rows=r["rows"],
    )
    save(co / "checks.json", summary)
    print(summary)


if __name__ == "__main__":
    main()
