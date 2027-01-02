"""New kind0x23 allocator function ABI on each saved all-stacks recipient."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import subprocess

import sptm_entry_slot_cpu_stacks_check as stacks
from sptm_boot_allocate_relocated_check import Result
from vnode_reference_check import Action, Bus, U, compressed, load, save

ENTRY, RETURN, PARENT_PC = 0x87334, 0x89F84, 0x74F90
KIND, PAGES, POOL = 0x23, 1, 2
OUTPUT = stacks.init.cpu.Q / "sptm-cpu-page-kind23"
PARENT = stacks.SOURCE / "stacks/all-stacks"


def fixture(parent):
    case = load(parent.parent / "input.json.gz")
    case["helper_ranges"] += [[0x89ED8, 0x89FE8]]
    case.update(context_scope="explicit kind0x23/one-page/pool2 function ABI on each own saved all-stacks RAM",
                actual_main=False, native_boot_admission=False)
    return case


def inputs(case, saved, *, own):
    """Set only the independent function ABI; RAM/MMU/keys stay actor-owned."""
    base = stacks.f.base(case)
    state = saved["final_state"] if own else saved["frame"]
    entry = dict(state, x=list(state["x"]))
    entry["x"][:3] = [KIND, PAGES, POOL]
    entry["x"][30] = base + RETURN
    result = dict(saved)
    if own:
        entry["known_mask"] |= 0x40000007
        result["final_state"] = entry
        result["result"] = dict(saved["result"], stop=base + ENTRY)
    else:
        entry["pc"] = base + ENTRY
        result.update(frame=entry, stop=base + ENTRY)
    result["function_abi"] = dict(entry=base + ENTRY, return_pc=base + RETURN,
        x0=KIND, x1=PAGES, x2=POOL, sp=entry["sp"], actual_main=False,
        origin="89F74..89F80 exact MOV/MOV/MOV/BL; direct function ABI only",
        actor_own_RAM=True, actor_own_MMU=True, parent_stop=base + PARENT_PC)
    return result


def read_va(d, address, width):
    physical, _ = stacks.live.translate(d, address)
    return int.from_bytes(d.main_reader.read(physical, width), "little")


def inventory(case, saved):
    d = stacks.restore(case, saved, ENTRY)
    base = stacks.f.base(case)
    try:
        words = {hex(off): d.main_words[base + off].hex() for off in
                 (0x89F74, 0x89F78, 0x89F7C, 0x89F80, 0x87504,
                  0x87508, 0x8750C, 0x87510, 0x87544, 0x875C0, 0x875D4, 0x87678)}
        assert [words[hex(off)] for off in (0x89F74, 0x89F78, 0x89F7C, 0x89F80)] == [
            "60048052", "21008052", "42008052", "edf4ff97"]
        phase = read_va(d, base + 0xA53F8, 8)
        start, used = [read_va(d, base + off, 4) for off in (0x59200, 0x59204)]
        phys = read_va(d, base + 0x5BB40, 8)
        metadata = read_va(d, base + 0x594E0, 8) + (start + used) * 16 + 2
        attribute_address = base + 0x5BB57 + KIND * 0x38
        assert phase == 0x37F
        assert (0x0048000002000002 >> KIND) & 1 == 0
        return dict(phase=phase, pool=POOL, pool_start=start, used=used,
            next_page=start + used, physical=phys + ((start + used) << 14),
            metadata=metadata, previous_kind=read_va(d, metadata, 1),
            attribute_address=attribute_address, attribute=read_va(d, attribute_address, 1),
            restricted=False, expected_callee=base + 0x877A8, words=words,
            architecture=saved["architecture"], standard_pauth_keys=saved["standard_pauth_keys"])
    finally:
        d.main_reader.close()


def build(out):
    here = Path(__file__).resolve().parent
    names = ("cpu_page_allocate", "boot_allocate", "boot_restrict", "permissions_tlb",
             "page_permissions", "tlb_dispatch")
    so = out / "reference.so"
    command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared",
               "-fPIC", "-Wl,--no-undefined", *(str(here / f"sptm_{name}.c") for name in names),
               "-o", str(so)]
    result = subprocess.run(command, capture_output=True, text=True)
    save(out / "build.json", dict(command=command, returncode=result.returncode,
                                  stdout=result.stdout, stderr=result.stderr))
    result.check_returncode()
    run = C.CDLL(str(so.resolve())).vm_sptm_cpu_page_allocate
    run.argtypes = [C.POINTER(Bus), U, C.POINTER(stacks.serial.State), C.POINTER(Result),
                    C.POINTER(stacks.serial.State)]
    run.restype = C.c_int
    return run


def reference(case, saved, run):
    d = stacks.restore(case, saved, ENTRY)
    base = stacks.f.base(case)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, value):
        try:
            if kind in (11, 20):
                word = int.from_bytes(d.main_words[pc], "little")
                event = stacks.control_event(d, kind, pc, word, operand)
                events.append(event)
                if not event["known"]:
                    return 0
                if kind == 20:
                    d.cpu.reg_write(stacks.f.rid(9), operand)
                if pc != base + stacks.ATOMIC:
                    d.cpu.emu_start(pc, 0, count=1)
                    assert d.cpu.reg_read(stacks.A.UC_ARM64_REG_PC) == pc + 4
                return 1
            modifier = value[0]
            actual = stacks.dt.pauth_step(d, kind, pc, operand, modifier)
            events.append(stacks.dt.event(d, pc, kind, operand, modifier, actual))
            value[0] = actual
            return 1
        except Exception as error:
            errors.append([hex(pc), repr(error)])
            return 0

    bus = stacks.live.data_bus(d, rows, paths, errors, action)
    initial = stacks.live.regions.state_from(saved["final_state"], stacks.serial.State)
    final, result = stacks.serial.State(), Result()
    status = run(C.byref(bus), base, C.byref(initial), C.byref(result), C.byref(final))
    dump = stacks.f.main.image.vr.pl.serial
    after = dict(metadata=read_va(d, result.last_metadata, 1),
                 pool_used=read_va(d, base + 0x59204, 4)) if result.returned else None
    own = stacks.snapshot(d, saved, rows, paths, events, final.nzcv)
    own.update(result=dump(result), final_state=dump(final), errors=errors,
        strict=[[status, result.stop, result.missing, result.width]] if status else [],
        after=after, function_abi=saved["function_abi"], actual_main=False,
        original_state_imported=False)
    return own


def check(out=OUTPUT, parent=PARENT):
    out, parent = Path(out), Path(parent)
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    case = fixture(parent)
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    save(out / "scope.json", dict(actual_main=False, parent=str(parent),
        hypothesis="kind0x23 uses original generic descriptor/permission initialization on each actor's actual phase37F inventory",
        expected="one pool2 page, kind0x23 metadata, descriptor-derived permissions, authenticated return89F84; full ordered RAM/knownCPU/PAuth equality",
        reject="kind-specific extra initializer, wrong metadata/counter/permissions, access/state divergence or missing real action"))
    for own, filename, source in ((False, "input-target.json.gz", "target.json.gz"),
                                  (True, "input-C.json.gz", "C-v1/C.json.gz")):
        path = out / filename
        if not path.exists():
            compressed(path, inputs(case, load(parent / source), own=own))
    target_input, own_input = [load(out / name) for name in ("input-target.json.gz", "input-C.json.gz")]
    inventories = {"original": inventory(case, target_input), "C": inventory(case, own_input)}
    assert inventories["original"] == inventories["C"]
    save(out / "inventory.json", inventories)
    tp = out / "target.json.gz"
    if not tp.exists():
        compressed(tp, stacks.original(case, target_input, ENTRY, RETURN))
    cp = co / "C.json.gz"
    if not cp.exists():
        compressed(cp, reference(case, own_input, build(co)))
    target, own = load(tp), load(cp)
    assert not own["errors"], own["errors"]
    summary = stacks.init.cpu.compare_state(target, own)
    base, inv = stacks.f.base(case), inventories["C"]
    r = own["result"]
    assert r["returned"] and r["stop"] == base + RETURN and not r["status"]
    assert r["value"] == r["physical"] == inv["physical"]
    assert r["last_metadata"] == inv["metadata"]
    assert own["after"] == dict(metadata=KIND, pool_used=inv["used"] + PAGES)
    writes = [row for row in own["accesses"] if row[0] == "w"]
    assert [row[2:] for row in writes if row[1] == base + 0x87544] == [[inv["metadata"], 1, "23"]]
    assert [int.from_bytes(bytes.fromhex(row[4]), "little") for row in writes
            if row[1] == base + 0x874DC] == [inv["used"] + 1]
    assert [int.from_bytes(bytes.fromhex(row[4]), "little") for row in own["accesses"]
            if row[0] == "r" and row[1] == base + 0x875C0] == [inv["attribute"]]
    assert any(event["kind"] == 17 and event["pc"] == base + 0x877A8
               for event in own["architecture_events"]), "actual877A8 permission callee not reached"
    old_pte = [int.from_bytes(bytes.fromhex(row[4]), "little") for row in own["accesses"]
               if row[0] == "r" and row[1] == base + 0x877F4]
    new_pte = [int.from_bytes(bytes.fromhex(row[4]), "little") for row in writes
               if row[1] == base + 0x87820]
    assert len(old_pte) == len(new_pte) == 1
    assert new_pte == [(old_pte[0] & 0xFF9FFFFFFFFFFF23) |
                       ((inv["attribute"] << 4) & 0xC0) | ((inv["attribute"] & 3) << 53)]
    assert not any(row[1] == base + 0x87918 for row in own["accesses"]), "unexpected restricted path"
    assert sum(event["kind"] == 20 for event in own["architecture_events"]) == 1
    assert target["frame"]["sp"] == own_input["final_state"]["sp"]
    assert own["standard_pauth_keys"] == own_input["standard_pauth_keys"]
    summary.update(status="PASS_KIND23_ACTUAL_GENERIC_PERMISSION_PATH", actual_main=False,
        phase=hex(inv["phase"]), kind=KIND, attribute=inv["attribute"],
        frame_metadata=hex(inv["metadata"]), physical=hex(inv["physical"]),
        pool_used_before=inv["used"], pool_used_after=own["after"]["pool_used"],
        parent_old_scopes_executed=0, actors_import_original_RAM=False)
    save(co / "checks.json", summary)
    print(summary, flush=True)
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--parent", type=Path, default=PARENT)
    args = parser.parse_args()
    check(args.output, args.parent)
