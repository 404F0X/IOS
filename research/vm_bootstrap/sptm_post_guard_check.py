"""New post-GXF main words on each actor's retained EL1t CPU and RAM."""
from __future__ import annotations

import argparse
import ctypes as C
from pathlib import Path
import re
import subprocess

import sptm_guarded_entry_check as prior
from sptm_loader_backing import LoaderBacking
from vnode_reference_check import Action, Bus, U, compressed, load, save

stacks = prior.stacks
START, END = 0x74FA4, 0x74FB8
PARENT = prior.PARENT / "guarded-entry"
SCOPES = ((0x74FA4, 0x74FB8), (0x75300, 0x75A84), (0x6B8B0, 0x6B8E4),
          (0x768B4, 0x76984), (0x94A84, 0x94AA4))


def bind(case):
    here = Path(__file__).resolve().parent
    text = (here / "sptm_post_guard.c").read_text()
    words = {int(pc, 16): int(word, 16) for pc, word in re.findall(
        r"case 0x([0-9a-f]+):\s*\{\s*/\* ([0-9A-F]{8}) ", text)}
    assert len(words) == sum((hi - lo) // 4 for lo, hi in SCOPES) == 559
    reader = LoaderBacking(case["plan"])
    try:
        for pc, word in words.items():
            assert reader.read(case["image_load_base"] + pc - 0x4000, 4) == word.to_bytes(4, "little")
    finally:
        reader.close()
    case["helper_ranges"] += [list(span) for span in SCOPES]
    case["context_scope"] = "same physical main EL1t post-GXF counter/protection setup"
    return dict(words=len(words), ranges=SCOPES, original_firmware_words_checked=True)


def build(out):
    here = Path(__file__).resolve().parent
    library = out / "reference.so"
    result = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-shared", "-fPIC", str(here / "sptm_post_guard.c"), "-o", str(library)],
        capture_output=True, text=True)
    (out / "build.log").write_text(result.stdout + result.stderr)
    result.check_returncode()
    run = C.CDLL(str(library.resolve())).vm_sptm_post_guard_state_at_reference
    run.argtypes = [C.POINTER(Bus), U, U, C.POINTER(stacks.serial.State), U,
                   C.POINTER(prior.prefix.old.Result), C.POINTER(stacks.serial.State)]
    return run


def verified_fetch(d, pc):
    physical, path = stacks.live.translate(d, pc)
    assert d.main_reader.read(physical, 4) == d.main_words[pc]
    d.pac_fetches.append(dict(pc=pc, physical=physical, word=d.main_words[pc].hex(), path=path))
    return physical, path


def control(d, provider, kind, pc, operand):
    """Real standard instructions; source vendor writes; strict other inputs."""
    cpu, base = d.cpu, stacks.f.base(d.c)
    word = int.from_bytes(d.main_words[pc], "little")
    event = dict(kind=kind, pc=pc, word=word, operand=operand, value=0,
                 known=False, native_hardware_completion=False)
    value, reason = 0, None
    op, _ = d.main_decoded[pc]
    if provider is None:
        reason = "post-guard source domain not selected"
    elif kind in (11, 14):
        reason = provider.ordering_reason(kind)
        if operand != word:
            reason = "maintenance operand differs from original word"
        if reason is None:
            before = stacks.live.context.banks(cpu)
            frame_before = stacks.live.cpu_frame(cpu)
            try:
                cpu.emu_start(pc, 0, count=1)
            except stacks.f.uc.UcError as exc:
                frame_after = stacks.live.cpu_frame(cpu)
                reason = "retained Unicorn CPU rejected original standard instruction: " + str(exc)
                assert frame_after == frame_before, (hex(pc), reason, frame_before, frame_after)
                event.update(execution="original instruction retained at strict software-ISA boundary",
                             instruction_rejection=str(exc))
            else:
                assert cpu.reg_read(stacks.A.UC_ARM64_REG_PC) == pc + 4
                event["execution"] = "actual retained-CPU standard instruction"
            assert stacks.live.context.banks(cpu) == before
    elif kind == 12 and pc == base + 0x75328:
        assert op == "mrs" and word == 0xD5382009 and operand == word
        before = stacks.live.context.banks(cpu)
        cpu.emu_start(pc, 0, count=1)
        value = cpu.reg_read(stacks.f.rid(9))
        assert value == before["ttbr0_el1"] and stacks.live.context.banks(cpu) == before
        event.update(execution="actual retained-CPU MRS TTBR0_EL1", current_TTBR0=value)
    else:
        known, value, source_event = provider.call(kind, pc, operand, word)
        event.update(source_event)
        if known:
            physical, path = verified_fetch(d, pc)
            cpu.reg_write(stacks.A.UC_ARM64_REG_PC, pc + 4)
            event.update(execution="original m1n1 control shadow on own reconstructed handle",
                         physical=physical, path=path)
        else:
            reason = source_event["reason"]
    if reason is not None:
        event["reason"] = reason
    event.update(known=reason is None, value=value)
    return reason is None, value, event


def pac(d, kind, pc, operand, modifier):
    cpu = d.cpu
    op = d.main_decoded[pc][0]
    assert (kind, op) in ((17, "pacibsp"), (18, "autibsp"))
    # AUTIBSP produces LR and falls through. It is not RETAB's branch result.
    cpu.reg_write(stacks.f.rid(30), operand)
    cpu.reg_write(stacks.A.UC_ARM64_REG_SP, modifier)
    cpu.emu_start(pc, 0, count=1)
    assert cpu.reg_read(stacks.A.UC_ARM64_REG_PC) == pc + 4
    return cpu.reg_read(stacks.f.rid(30))


def actor(case, parent, saved, out, own, selected):
    d = stacks.restore(case, saved, START)
    cpu, base = d.cpu, stacks.f.base(case)
    assert cpu.reg_read(stacks.A.UC_ARM64_REG_PSTATE) & 15 == 4
    provider = None
    rows, paths, events, errors, retired = [], [], [], [], []
    strict = []
    try:
        if selected:
            from sptm_post_guard_domain import Provider
            filename = "C-v1/C.json.gz" if own else "target.json.gz"
            provider = Provider(case, load(parent.parents[2] / filename),
                load(parent.parent / filename), saved, "C" if own else "original", d, out)
        if own:
            @Action
            def action(_, kind, pc, operand, value):
                try:
                    if kind in (17, 18):
                        modifier = value[0]
                        actual = pac(d, kind, pc, operand, modifier)
                        events.append(stacks.dt.event(d, pc, kind, operand, modifier, actual))
                        value[0] = actual
                        return 1
                    known, actual, event = control(d, provider, kind, pc, operand)
                    events.append(event)
                    value[0] = actual
                    return int(known)
                except Exception as exc:
                    errors.append([hex(pc), repr(exc)])
                    return 0

            run = build(out)
            bus = stacks.live.data_bus(d, rows, paths, errors, action)
            initial = stacks.live.regions.state_from(saved["final_state"], stacks.serial.State)
            result, final = prior.prefix.old.Result(), stacks.serial.State()
            status = run(C.byref(bus), base, base + START, C.byref(initial), base + END,
                         C.byref(result), C.byref(final))
            strict = [[status, result.stop, result.missing, result.width]] if status else []
            dump = stacks.f.main.image.vr.pl.serial
            flags = final.nzcv
            specific = dict(result=dump(result), final_state=dump(final), errors=errors,
                            original_state_imported=False)
        else:
            stacks.live.track_memory(d, rows, paths)
            while (pc := cpu.reg_read(stacks.A.UC_ARM64_REG_PC)) != base + END:
                assert len(retired) < 1200 and pc in d.main_words, hex(pc)
                op, args = d.main_decoded[pc]
                if op in ("msr", "mrs", "tlbi", "dsb", "isb"):
                    word = int.from_bytes(d.main_words[pc], "little")
                    kind = {"msr": 13, "mrs": 12, "tlbi": 14}.get(op, 11)
                    operand = cpu.reg_read(stacks.f.rid(word & 31)) if kind == 13 else word
                    known, _, event = control(d, provider, kind, pc, operand)
                    events.append(event)
                    if not known:
                        strict = [[3, pc, word, 0]]
                        break
                else:
                    if op in ("pacibsp", "autibsp"):
                        kind = 17 if op == "pacibsp" else 18
                        operand = cpu.reg_read(stacks.f.rid(30))
                        modifier = cpu.reg_read(stacks.A.UC_ARM64_REG_SP)
                    cpu.emu_start(pc, 0, count=1)
                    if op in ("pacibsp", "autibsp"):
                        events.append(stacks.dt.event(d, pc, kind, operand, modifier,
                                                      cpu.reg_read(stacks.f.rid(30))))
                retired.append(pc)
            frame = stacks.live.cpu_frame(cpu)
            flags = frame["nzcv"]
            specific = dict(frame=frame, instructions=len(retired), trace=retired,
                            stop=frame["pc"], status=strict[0][0] if strict else 0)
        model = provider.state() if provider is not None else None
        pstate = (cpu.reg_read(stacks.A.UC_ARM64_REG_PSTATE) & 0x0FFFFFFF) | (flags << 28)
        data = stacks.snapshot(d, saved, rows, paths, events, flags)
        data["architecture"]["PSTATE"] = pstate
        if provider is not None:
            data["architecture"]["source_protection"] = provider.protection
        data.update(**specific, strict=strict, post_guard=model, actual_main=True,
                    native_boot_admission=False, continuation_complete=not bool(strict))
        return data
    finally:
        if provider is not None:
            provider.close()
        d.main_reader.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    choices = parser.add_mutually_exclusive_group()
    choices.add_argument("--strict-only", action="store_true")
    choices.add_argument("--source-only", action="store_true")
    args = parser.parse_args()
    case = load(args.parent / "input.json.gz")
    receipt = bind(case)
    selected_modes = (False,) if args.strict_only else (True,) if args.source_only else (False, True)
    base = stacks.f.base(case)
    for selected in selected_modes:
        out = args.parent / "post-guard" / ("source" if selected else "strict")
        co = out / "C-v1"
        co.mkdir(parents=True, exist_ok=True)
        if (co / "checks.json").exists():
            print(out.name, "saved PASS", flush=True)
            continue
        if not (out / "input.json.gz").exists():
            compressed(out / "input.json.gz", case)
            save(out / "source.json", receipt)
            save(out / "experiment.json", dict(
                hypothesis="own retained guarded main can execute the next counter setup words",
                expected="strict AGTCNTRDIR stop; source timer writes then actual standard maintenance/TTBR read",
                reject="cold CTRR values admitted as current hardware, ancestor guest replay, imported final CPU or RAM",
                source_selected=selected, old_guest_words_executed=0))
        assert load(out / "input.json.gz") == case
        for own, filename, saved_name, directory in (
            (False, out / "target.json.gz", "target.json.gz", out),
            (True, co / "C.json.gz", "C-v1/C.json.gz", co)):
            if not filename.exists():
                compressed(filename, actor(case, args.parent, load(args.parent / saved_name),
                                            directory, own, selected))
        target, independent = load(out / "target.json.gz"), load(co / "C.json.gz")
        assert not independent["errors"], independent["errors"]
        report = stacks.init.cpu.compare_state(target, independent)
        assert target["post_guard"] == independent["post_guard"]
        assert target["frame"]["q"] == load(args.parent / "target.json.gz")["frame"]["q"]
        if not selected:
            assert target["strict"] == [[3, base + 0x75318, 0xD519F1A8, 0]]
        else:
            assert target["post_guard"]["new_timer_writes"] == dict.fromkeys(
                ("AGTCNTRDIR_EL1", "AGTCNTRDIR_EL12"), 3)
        report.update(status="PASS", actual_main=True, source_selected=selected,
                      continuation_complete=not bool(target["strict"]),
                      full_PSTATE=hex(target["architecture"]["PSTATE"]),
                      cold_CTRR_values_admitted=False, old_guest_words_executed=0)
        save(co / "checks.json", report)
        print(out.name, "PASS", report["instructions"], report["accesses"],
              report["mutable_bytes"], report["stop"], flush=True)


if __name__ == "__main__":
    main()
