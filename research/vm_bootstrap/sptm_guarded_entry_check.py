"""Original source-backed GENTER and guarded bootstrap on each owned CPU."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import subprocess

import sptm_gxf_setup_check as prefix
from sptm_guarded_entry_domain import Provider
from vnode_reference_check import Action, Bus, U, compressed, load, save

stacks = prefix.stacks
START, END = 0x6B8AC, 0x74FA4
PARENT = prefix.PARENT / "gxf-setup/source"


class Frame(C.Structure):
    _fields_ = [(name, U) for name in ("pc", "sp", "pstate")]


Enter = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.POINTER(Frame), C.POINTER(Frame))


def build(out):
    here = Path(__file__).resolve().parent
    so = out / "reference.so"
    proc = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                           "-shared", "-fPIC", str(here / "sptm_guarded_entry.c"), "-o", str(so)],
                          capture_output=True, text=True)
    (out / "build.log").write_text(proc.stdout + proc.stderr)
    assert proc.returncode == 0, proc.stderr
    run = C.CDLL(str(so.resolve())).vm_sptm_guarded_entry_state_at_reference
    run.argtypes = [C.POINTER(Bus), U, U, C.POINTER(stacks.serial.State),
                    C.POINTER(U), Enter, C.c_void_p, C.POINTER(prefix.old.Result),
                    C.POINTER(stacks.serial.State)]
    return run


def actor(case, saved_sprr, saved, out, own):
    d = stacks.restore(case, saved, START)
    source = Provider(case, saved_sprr, saved, "C" if own else "original", d, out)
    rows, paths, events, errors = [], [], [], []
    cpu, base = d.cpu, stacks.f.base(case)
    strict, retired = [], []
    try:
        if own:
            @Action
            def action(_, kind, pc, operand, value):
                try:
                    known, actual, event = source.call(kind, pc, operand)
                    events.append(event)
                    value[0] = actual
                    return int(known)
                except Exception as exc:
                    errors.append([hex(pc), repr(exc)])
                    return 0

            @Enter
            def enter(_, pc, word, initial, output):
                try:
                    known, frame = source.enter(pc, word, {name: getattr(initial.contents, name)
                                                          for name in ("pc", "sp", "pstate")})
                    events.append(source.events[-1])
                    if known:
                        for name in ("pc", "sp", "pstate"):
                            setattr(output.contents, name, frame[name])
                    return int(known)
                except Exception as exc:
                    errors.append([hex(pc), repr(exc)])
                    return 0

            run = build(out)
            bus = stacks.live.data_bus(d, rows, paths, errors, action)
            initial = stacks.live.regions.state_from(saved["final_state"], stacks.serial.State)
            result, final = prefix.old.Result(), stacks.serial.State()
            pstate = U(cpu.reg_read(stacks.A.UC_ARM64_REG_PSTATE))
            status = run(C.byref(bus), base, base + START, C.byref(initial), C.byref(pstate),
                         enter, None, C.byref(result), C.byref(final))
            strict = [[status, result.stop, result.missing, result.width]] if status else []
            flags = final.nzcv
            dump = stacks.f.main.image.vr.pl.serial
            specific = dict(result=dump(result), final_state=dump(final), errors=errors,
                            original_state_imported=False, projected_PSTATE=pstate.value)
            assert pstate.value == cpu.reg_read(stacks.A.UC_ARM64_REG_PSTATE)
        else:
            stacks.live.track_memory(d, rows, paths)
            while (pc := cpu.reg_read(stacks.A.UC_ARM64_REG_PC)) != base + END:
                assert len(retired) < 40, hex(pc)
                if pc == base + START:
                    known, _ = source.enter(pc, 0x00201420,
                        dict(pc=pc, sp=cpu.reg_read(stacks.A.UC_ARM64_REG_SP),
                             pstate=cpu.reg_read(stacks.A.UC_ARM64_REG_PSTATE)))
                    events.append(source.events[-1])
                    if not known:
                        strict = [[3, pc, 0x00201420, 0]]
                        break
                else:
                    op, args = d.main_decoded[pc]
                    if op in ("msr", "isb", "tlbi", "dsb", "ic"):
                        word = int.from_bytes(d.main_words[pc], "little")
                        kind = 13 if op == "msr" else 14 if op == "tlbi" else 11
                        operand = (0 if pc - base in (0x6B874, 0x6B87C)
                                   else cpu.reg_read(stacks.f.rid(0))) if kind == 13 else word
                        known, _, event = source.call(kind, pc, operand)
                        events.append(event)
                        if not known:
                            strict = [[3, pc, word, 0]]
                            break
                    else:
                        cpu.emu_start(pc, 0, count=1)
                retired.append(pc)
            frame = stacks.live.cpu_frame(cpu)
            flags = frame["nzcv"]
            specific = dict(frame=frame, instructions=len(retired), trace=retired,
                            stop=frame["pc"], status=strict[0][0] if strict else 0)
        model = source.state()
        data = stacks.snapshot(d, saved, rows, paths, events, flags)
        data["architecture"]["PSTATE"] = cpu.reg_read(stacks.A.UC_ARM64_REG_PSTATE)
        data.update(**specific, strict=strict, guarded_entry=model, actual_main=True,
                    native_boot_admission=False, continuation_complete=not bool(strict))
        return data
    finally:
        source.close()
        d.main_reader.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    args = parser.parse_args()
    case = load(args.parent / "input.json.gz")
    case["helper_ranges"] += [[0x6B838, 0x6B884]]
    case["context_scope"] = "same physical main original-source GENTER and guarded entry"
    root, out = args.parent.parents[1], args.parent / "guarded-entry"
    # parent is post-layout-sprr/source/gxf-setup/source. The predecessor
    # source scope is two directory levels above it.
    assert (root / "target.json.gz").exists()
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved guarded-entry PASS")
        return
    compressed(out / "input.json.gz", case)
    save(out / "experiment.json", dict(
        hypothesis="pinned original GENTER and register remap execute this main's guarded bootstrap",
        expected="same source handle, real world/SP-link semantics, actual retained-CPU maintenance and RET74FA4",
        reject="source table allocation, source TTBR substitution, root/key replacement or imported final frame",
        old_guest_main_words_reexecuted=0, native_hardware_completion=False))
    for own, filename, parent_name, sprr_name, directory in (
        (False, out / "target.json.gz", "target.json.gz", "target.json.gz", out),
        (True, co / "C.json.gz", "C-v1/C.json.gz", "C-v1/C.json.gz", co)):
        if not filename.exists():
            compressed(filename, actor(case, load(root / sprr_name),
                                       load(args.parent / parent_name), directory, own))
    target, independent = load(out / "target.json.gz"), load(co / "C.json.gz")
    assert not independent["errors"], independent["errors"]
    report = stacks.init.cpu.compare_state(target, independent)
    assert target["guarded_entry"] == independent["guarded_entry"]
    assert not target["strict"] and not target["accesses"]
    base, final = stacks.f.base(case), independent["final_state"]
    assert final["sp"] == load(args.parent / "C-v1/C.json.gz")["final_state"]["sp"]
    assert final["x"][0] == 0xFF and report["stop"] == hex(base + END)
    assert target["architecture"]["PSTATE"] == independent["architecture"]["PSTATE"]
    assert target["guarded_entry"]["GENTER_completed"] is True
    report.update(status="PASS", actual_main=True, source_model=independent["guarded_entry"],
                  full_PSTATE=hex(target["architecture"]["PSTATE"]), continuation_complete=True)
    save(co / "checks.json", report)
    print("guarded-entry PASS", report["instructions"], report["stop"], flush=True)


if __name__ == "__main__":
    main()
