"""Re-enter the DT initializer on the post-relocation software CPU and RAM."""

import argparse
import ctypes as C
from pathlib import Path

import sptm_dt_initialize_check as dt
import sptm_entry_slot_relocate_check as prior
from vnode_reference_check import Action, Invoke, U, compressed, load, save

f, A = prior.f, prior.A
CALL, ENTRY, RETURN = 0x896A8, 0x72924, 0x896AC


def enter(case, saved):
    domain = prior.restore(case, saved, CALL)
    base = f.base(case)
    cpu = domain.cpu
    assert domain.main_decoded[base + CALL][0] == "bl"
    cpu.emu_start(base + CALL, 0, count=1)
    assert cpu.reg_read(A.UC_ARM64_REG_PC) == base + ENTRY
    assert cpu.reg_read(f.rid(30)) == base + RETURN
    return domain


def event(domain, pc, kind, operand, modifier, value):
    return dict(
        pc=pc,
        kind=kind,
        word=int.from_bytes(domain.main_words[pc], "little"),
        operand=operand,
        modifier=modifier,
        value=value,
    )


def checkpoint(domain, saved, rows, paths, events):
    bank = prior.context.banks(domain.cpu)
    assert bank == saved["software_cpu_bank_after"]
    return dict(
        accesses=rows,
        translated_accesses=paths,
        architecture_events=events,
        overlays=domain.main_reader.state()["overlays"],
        fetches=domain.pac_fetches,
        architecture=saved["architecture"],
        context_fetch_epoch=saved["context_fetch_epoch"],
        completion=saved["completion"],
        software_cpu_bank_after=bank,
        standard_pauth_keys={
            k: domain.cpu.cpr_read(*enc) for k, enc in f.mmu.prior.KEY_ENCODINGS.items()
        },
        native_boot_admission=False,
    )


def original(case, saved):
    domain = enter(case, saved)
    cpu, base = domain.cpu, f.base(case)
    rows, paths, events = [], [], []
    prior.track_memory(domain, rows, paths)
    while (pc := cpu.reg_read(A.UC_ARM64_REG_PC)) != base + RETURN:
        assert len(domain.pac_fetches) < 10000 and pc in domain.main_words, hex(pc)
        op = domain.main_decoded[pc][0]
        if op in ("pacibsp", "retab"):
            lr, sp = cpu.reg_read(f.rid(30)), cpu.reg_read(A.UC_ARM64_REG_SP)
        try:
            cpu.emu_start(pc, 0, count=1)
        except Exception as exc:
            raise RuntimeError((hex(pc - base), domain.main_decoded[pc], len(rows))) from exc
        if op in ("pacibsp", "retab"):
            kind = 17 if op == "pacibsp" else 18
            value = cpu.reg_read(f.rid(30) if kind == 17 else A.UC_ARM64_REG_PC)
            events.append(event(domain, pc, kind, lr, sp, value))
    frame = prior.cpu_frame(cpu)
    state = checkpoint(domain, saved, rows, paths, events)
    state["architecture"] = dict(state["architecture"], PSTATE=cpu.reg_read(A.UC_ARM64_REG_PSTATE))
    state.update(frame=frame, stop=pc, instructions=len(domain.pac_fetches), status=0, strict=[])
    domain.main_reader.close()
    return state


def pauth_step(domain, kind, pc, operand, modifier):
    if kind == 17:
        return domain.pac(kind, pc, operand, modifier)
    if kind != 18:
        raise ValueError(kind)
    assert domain.main_decoded[pc][0] == "retab"
    cpu = domain.cpu
    cpu.reg_write(f.rid(30), operand)
    cpu.reg_write(A.UC_ARM64_REG_SP, modifier)
    cpu.emu_start(pc, 0, count=1)
    return cpu.reg_read(A.UC_ARM64_REG_PC)


def reference(case, saved, out):
    lib = dt.build(out / "dt")
    domain = enter(case, saved)
    cpu, base = domain.cpu, f.base(case)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, result):
        modifier = result[0]
        try:
            value = pauth_step(domain, kind, pc, operand, modifier)
            events.append(event(domain, pc, kind, operand, modifier, value))
            result[0] = value
            return 1
        except Exception as exc:
            errors.append([hex(pc), str(exc)])
            return 0

    @Invoke
    def invoke(_, call, response):
        response.contents.status = 4
        response.contents.stop = response.contents.missing = call.contents.target
        return 0

    bus = prior.data_bus(domain, rows, paths, errors, action)
    entry = saved["final_state"]
    preserved = sum(1 << i for i in range(19, 30))
    assert entry["known_mask"] & preserved == preserved and entry["sp_known"]
    x = list(entry["x"])
    x[30] = cpu.reg_read(f.rid(30))
    r = dt.Result()
    lib.vm_sptm_dt_initialize_reference(
        C.byref(bus), base + ENTRY, (U * 31)(*x), entry["sp"], x[30], 8, invoke, None, C.byref(r)
    )
    own = checkpoint(domain, saved, rows, paths, events)
    own.update(result=f.main.image.vr.pl.serial(r), errors=errors, original_state_imported=False)
    if not r.status and r.returned:
        # 72994..729B8 selects the phase operand, returns the prior phase
        # in X9 and falls through only on a zero final TST.
        assert not r.old_phase & r.phase_operand and events[-1]["kind"] == 18
        x[0], x[8], x[9], x[10] = r.value, r.phase_operand, r.old_phase, 2
        x[30] = cpu.reg_read(f.rid(30))
        assert x[30] == events[-1]["operand"]
        own["final_state"] = dict(
            x=x, known_mask=preserved | 0x40000701, sp=entry["sp"], sp_known=1, nzcv=4, nzcv_known=1
        )
        pstate = (saved["architecture"]["PSTATE"] & 0x0FFFFFFF) | (4 << 28)
        own["architecture"] = dict(own["architecture"], PSTATE=pstate)
    domain.main_reader.close()
    return own


def compare(case, root, target, out):
    out.mkdir(exist_ok=True)
    cp = out / "C.json.gz"
    if not cp.exists():
        compressed(cp, reference(case, load(root / "C-v1/C.json.gz"), out))
    own = load(cp)
    r = own["result"]
    assert not own["errors"] and r["status"] == 0 and r["returned"], (own["errors"], r)
    assert r["stop"] == target["stop"] == f.base(case) + RETURN
    assert (r["old_phase"], r["phase_operand"], r["phase"]) == (0x17B, 4, 0x17F)
    assert r["value"] == 1 and r["node"]
    for key in (
        "accesses",
        "translated_accesses",
        "architecture_events",
        "architecture",
        "software_cpu_bank_after",
        "standard_pauth_keys",
    ):
        assert own[key] == target[key], key
    assert prior.memory_runs(own["overlays"]) == prior.memory_runs(target["overlays"])
    state, frame = own["final_state"], target["frame"]
    assert frame["sp"] == state["sp"] and frame["nzcv"] == state["nzcv"]
    for i, value in enumerate(state["x"]):
        if state["known_mask"] >> i & 1:
            assert frame["x"][i] == value, i
    assert r["reads"] + r["writes"] == len(target["accesses"])
    assert r["actions"] == len(target["architecture_events"])
    summary = dict(
        status="PASS_SECOND_DT_RETURN",
        stop=hex(r["stop"]),
        new_original_words=target["instructions"],
        known_mask=hex(state["known_mask"]),
        result=r,
        ordered_accesses=len(target["accesses"]),
        mutable_physical_bytes=sum(len(row["data"]) // 2 for row in own["overlays"]),
        original_state_imported_into_C=False,
        native_boot_admission=False,
    )
    save(out / "checks.json", summary)
    print(summary["status"], hex(r["node"]), hex(r["old_phase"]), hex(r["phase"]), r["actions"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=prior.OUTPUT)
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    root = args.root
    assert load(root / "C-v1/checks.json")["status"] == "PASS_PHYSICAL_SLOT_RELOCATION"
    out = root / "dt"
    out.mkdir(exist_ok=True)
    case = load(root / "input.json.gz")
    case["helper_ranges"] += [[ENTRY, 0x729F8]]
    case["context_scope"] = "second DT initializer on published translation roots"
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    tp = out / "target.json.gz"
    if not tp.exists():
        compressed(tp, original(case, load(root / "target.json.gz")))
    target = load(tp)
    print("CPU", hex(target["stop"]), target["instructions"], len(target["accesses"]))
    if not args.targets_only:
        compare(case, root, target, out / "C-v1")


if __name__ == "__main__":
    main()
