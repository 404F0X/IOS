"""Resume the retained post-SPRR physical main through GXF register setup.

Only this new continuation executes. The GENTER word is fetched and left
pending; no guarded-world success or native hardware behavior is supplied.
"""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import subprocess

import sptm_post_layout_sprr_check as old
from vnode_reference_check import Action, Bus, U, compressed, load, save

stacks = old.stacks
START, END = 0x74F94, 0x6B8AC
GENTER_WORD = 0x00201420
PARENT = old.PARENT / "post-layout-sprr/source"


def provider(case, saved, actor, d, out, selected):
    if not selected:
        return None
    from sptm_gxf_setup_domain import Provider
    return Provider(case, saved, actor, d, out)


def step(d, source, kind, pc, operand):
    word = int.from_bytes(d.main_words[pc], "little")
    if source is None:
        known, value = False, 0
        event = dict(kind=kind, pc=pc, word=word, operand=operand,
                     known=False, reason="GXF source domain not selected")
    else:
        known, value, event = source.call(kind, pc, operand)
    physical, path = stacks.live.translate(d, pc)
    assert d.main_reader.read(physical, 4) == d.main_words[pc]
    if kind == 13:
        d.pac_fetches.append(dict(pc=pc, physical=physical, word=d.main_words[pc].hex(), path=path))
        if known:
            d.cpu.reg_write(stacks.A.UC_ARM64_REG_PC, pc + 4)
        event.update(execution="pinned m1n1 MMU_REG/VREG_STORED register projection",
                     fetch_physical=physical, fetch_path=path)
    elif known:
        before = stacks.live.context.banks(d.cpu)
        d.cpu.emu_start(pc, 0, count=1)
        assert d.cpu.reg_read(stacks.A.UC_ARM64_REG_PC) == pc + 4
        after = stacks.live.context.banks(d.cpu)
        assert after == before
        event.update(execution="actual retained-CPU ISB", fetch_physical=physical,
                     fetch_path=path, software_cpu_before=before, software_cpu_after=after)
    return known, value, event


def snapshot(d, saved, rows, paths, events, flags, source):
    data = stacks.snapshot(d, saved, rows, paths, events, flags)
    data["post_layout_gxf"] = source.state() if source is not None else None
    return data


def original(case, saved, out, selected):
    d = stacks.restore(case, saved, START)
    source = provider(case, saved, "original", d, out, selected)
    rows, paths, events, retired, strict = [], [], [], [], []
    stacks.live.track_memory(d, rows, paths)
    cpu, base = d.cpu, stacks.f.base(case)
    try:
        while True:
            pc = cpu.reg_read(stacks.A.UC_ARM64_REG_PC)
            if pc == base + END:
                physical, path = stacks.live.translate(d, pc)
                assert int.from_bytes(d.main_reader.read(physical, 4), "little") == GENTER_WORD
                pending = dict(pc=pc, physical=physical, path=path, word=GENTER_WORD,
                               instruction_executed=False)
                strict = [[4, pc, GENTER_WORD, 0]]
                break
            assert len(retired) < 50 and pc in d.main_words, hex(pc)
            op, args = d.main_decoded[pc]
            if op in ("msr", "isb"):
                kind = 13 if op == "msr" else 11
                operand = cpu.reg_read(stacks.f.rid(1)) if kind == 13 else int.from_bytes(d.main_words[pc], "little")
                known, value, event = step(d, source, kind, pc, operand)
                events.append(event)
                if not known:
                    strict = [[3, pc, int.from_bytes(d.main_words[pc], "little"), 0]]
                    pending = None
                    break
            else:
                cpu.emu_start(pc, 0, count=1)
            retired.append(pc)
        frame = stacks.live.cpu_frame(cpu)
        data = snapshot(d, saved, rows, paths, events, frame["nzcv"], source)
        data.update(frame=frame, stop=frame["pc"], status=strict[0][0],
                    strict=strict, instructions=len(retired), trace=retired,
                    GENTER_pending=pending, actual_main=True,
                    continuation_complete=False)
        return data
    finally:
        if source is not None:
            source.close()
        d.main_reader.close()


def build(out):
    here = Path(__file__).resolve().parent
    so = out / "reference.so"
    proc = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                           "-shared", "-fPIC", str(here / "sptm_gxf_setup.c"), "-o", str(so)],
                          capture_output=True, text=True)
    (out / "build.log").write_text(proc.stdout + proc.stderr)
    assert proc.returncode == 0, proc.stderr
    run = C.CDLL(str(so.resolve())).vm_sptm_gxf_setup_state_at_reference
    run.argtypes = [C.POINTER(Bus), U, U, C.POINTER(stacks.serial.State), U,
                    C.POINTER(old.Result), C.POINTER(stacks.serial.State)]
    return run


def reference(case, saved, out, selected):
    run = build(out)
    d = stacks.restore(case, saved, START)
    source = provider(case, saved, "C", d, out, selected)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, value):
        try:
            known, actual, event = step(d, source, kind, pc, operand)
            events.append(event)
            value[0] = actual
            return int(known)
        except Exception as exc:
            errors.append([hex(pc), repr(exc)])
            return 0

    try:
        bus = stacks.live.data_bus(d, rows, paths, errors, action)
        initial = stacks.live.regions.state_from(saved["final_state"], stacks.serial.State)
        result, final = old.Result(), stacks.serial.State()
        base = stacks.f.base(case)
        status = run(C.byref(bus), base, base + START, C.byref(initial), 0,
                     C.byref(result), C.byref(final))
        data = snapshot(d, saved, rows, paths, events, final.nzcv, source)
        dump = stacks.f.main.image.vr.pl.serial
        data.update(result=dump(result), final_state=dump(final), errors=errors,
                    strict=[[status, result.stop, result.missing, result.width]],
                    original_state_imported=False, actual_main=True,
                    continuation_complete=False)
        return data
    finally:
        if source is not None:
            source.close()
        d.main_reader.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--source-only", action="store_true")
    modes.add_argument("--strict-only", action="store_true")
    args = parser.parse_args()
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[START, 0x74FA4], [0x6B884, END]]
    case["context_scope"] = "retained physical main post-SPRR GXF setup"
    base = stacks.f.base(case)
    choices = (False,) if args.strict_only else (True,) if args.source_only else (False, True)
    for selected in choices:
        out = args.parent / "gxf-setup" / ("source" if selected else "strict")
        co = out / "C-v1"
        co.mkdir(parents=True, exist_ok=True)
        if (co / "checks.json").exists():
            print(out.name, "saved PASS")
            continue
        compressed(out / "input.json.gz", case)
        save(out / "experiment.json", dict(
            hypothesis="current main can prepare real GXF register targets on its own retained stack",
            expected="strict CONFIG boundary; pinned original stored cases reach pending GENTER",
            reject="imported final state, substituted current roots/keys, invented world transition",
            source_selected=selected, old_guest_words_reexecuted=0))
        tp, cp = out / "target.json.gz", co / "C.json.gz"
        if not tp.exists():
            compressed(tp, original(case, load(args.parent / "target.json.gz"), out, selected))
        if not cp.exists():
            compressed(cp, reference(case, load(args.parent / "C-v1/C.json.gz"), co, selected))
        target, own = load(tp), load(cp)
        assert not own["errors"], own["errors"]
        report = stacks.init.cpu.compare_state(target, own)
        assert target["post_layout_gxf"] == own["post_layout_gxf"]
        assert not target["accesses"] and not own["accesses"]
        stop, word = (base + END, GENTER_WORD) if selected else (base + 0x6B888, 0xD51EF141)
        assert target["strict"] == [[4 if selected else 3, stop, word, 0]]
        if selected:
            registers = own["post_layout_gxf"]["stored_registers"]
            assert registers["values"] == {"GXF_ENTER_EL1": base + 0x6B838,
                                            "GXF_ABORT_EL1": base + 0x72844}
            assert own["post_layout_gxf"]["source"]["community_SPRR"]["mmu_el20"]["gxf_config"] == 1
            assert own["final_state"]["x"][19] == own["final_state"]["x"][0] == base + 0x9C030
            assert own["final_state"]["x"][1] == own["final_state"]["sp"]
            assert own["final_state"]["x"][30] == base + 0x74FA4
        report.update(status="PASS", source_selected=selected,
                      source_model=own["post_layout_gxf"], actual_main=True,
                      GENTER_executed=False, continuation_complete=False)
        save(co / "checks.json", report)
        print(out.name, "PASS", report["instructions"], report["stop"], flush=True)


if __name__ == "__main__":
    main()
