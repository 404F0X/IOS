"""Resume the physical main through its ordinary post-layout SPRR call."""

import argparse
import ctypes as C
from pathlib import Path
import subprocess

import sptm_entry_slot_cpu_stacks_check as stacks
from sptm_boot_allocate_relocated_check import Result
from vnode_reference_check import Action, Bus, U, compressed, load, save

START, END = 0x74F90, 0x74F94
PARENT = stacks.SOURCE / "stacks/all-stacks"


def action_step(d, provider, kind, pc, operand):
    word = int.from_bytes(d.main_words[pc], "little")
    if provider is None:
        known, value = False, 0
        event = dict(kind=kind, pc=pc, word=word, operand=operand, known=False,
                     reason="post-layout SPRR source domain not selected")
    else:
        known, value, event = provider.call(kind, pc, operand)
    if kind in (12, 13):
        physical, path = stacks.live.translate(d, pc)
        assert d.main_reader.read(physical, 4) == d.main_words[pc]
        d.pac_fetches.append(dict(pc=pc, physical=physical, word=d.main_words[pc].hex(), path=path))
        if known:
            d.cpu.reg_write(stacks.A.UC_ARM64_REG_PC, pc + 4)
        event.update(execution="pinned m1n1 Apple-register software projection",
                     fetch_physical=physical, fetch_path=path)
    elif known:
        before = stacks.live.context.banks(d.cpu)
        d.cpu.emu_start(pc, 0, count=1)
        assert d.cpu.reg_read(stacks.A.UC_ARM64_REG_PC) == pc + 4
        after = stacks.live.context.banks(d.cpu)
        assert after == before
        event.update(execution="actual bound current-CPU maintenance instruction",
                     software_cpu_before=before, software_cpu_after=after)
    return known, value, event


def open_provider(case, saved, actor, domain, out, selected):
    if not selected:
        return None
    import sptm_post_layout_sprr_domain as source
    return source.Provider(case, saved, actor, domain, out)


def snapshot(d, saved, rows, paths, events, flags, provider):
    model = provider.state() if provider is not None else None
    result = stacks.snapshot(d, saved, rows, paths, events, flags)
    result["post_layout_sprr"] = model
    return result


def original(case, saved, out, selected):
    d = stacks.restore(case, saved, START)
    provider = open_provider(case, saved, "original", d, out, selected)
    cpu, base = d.cpu, stacks.f.base(case)
    rows, paths, events, retired = [], [], [], []
    stacks.live.track_memory(d, rows, paths)
    strict = []
    try:
        while (pc := cpu.reg_read(stacks.A.UC_ARM64_REG_PC)) != base + END:
            assert len(retired) < 100 and pc in d.main_words, hex(pc)
            op, arguments = d.main_decoded[pc]
            if op in ("msr", "mrs", "tlbi", "dsb", "isb"):
                word = int.from_bytes(d.main_words[pc], "little")
                kind = {"msr": 13, "mrs": 12, "tlbi": 14}.get(op, 11)
                operand = cpu.reg_read(stacks.f.rid(0)) if kind == 13 else word
                known, value, event = action_step(d, provider, kind, pc, operand)
                events.append(event)
                if not known:
                    strict = [[3, pc, word, 0]]
                    break
                if kind == 12:
                    destination = int(arguments.split(",")[0].strip()[1:])
                    cpu.reg_write(stacks.f.rid(destination), value)
            else:
                cpu.emu_start(pc, 0, count=1)
                if pc == base + 0x6B7E4 and cpu.reg_read(stacks.A.UC_ARM64_REG_PC) == pc:
                    strict = [[4, pc, pc, 0]]
                    break
            retired.append(pc)
        frame = stacks.live.cpu_frame(cpu)
        data = snapshot(d, saved, rows, paths, events, frame["nzcv"], provider)
        data.update(frame=frame, stop=frame["pc"], status=strict[0][0] if strict else 0,
                    strict=strict, instructions=len(retired), trace=retired,
                    projected_register_operations=sum(e["kind"] in (12, 13) and e["known"] for e in events))
        return data
    finally:
        if provider is not None:
            provider.close()
        d.main_reader.close()


def build(out):
    here = Path(__file__).resolve().parent
    so = out / "reference.so"
    p = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-shared", "-fPIC", str(here / "sptm_post_layout_sprr.c"), "-o", str(so)],
                       capture_output=True, text=True)
    (out / "build.log").write_text(p.stdout + p.stderr)
    assert not p.returncode, p.stderr
    run = C.CDLL(str(so.resolve())).vm_sptm_post_layout_sprr_state_at_reference
    run.argtypes = [C.POINTER(Bus), U, U, C.POINTER(stacks.serial.State), U,
                    C.POINTER(Result), C.POINTER(stacks.serial.State)]
    return run


def reference(case, saved, out, selected):
    run = build(out)
    d = stacks.restore(case, saved, START)
    provider = open_provider(case, saved, "C", d, out, selected)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, value):
        try:
            known, actual, event = action_step(d, provider, kind, pc, operand)
            events.append(event)
            value[0] = actual
            return int(known)
        except Exception as exc:
            errors.append([hex(pc), repr(exc)])
            return 0

    try:
        bus = stacks.live.data_bus(d, rows, paths, errors, action)
        state_type = stacks.serial.State
        initial = stacks.live.regions.state_from(saved["final_state"], state_type)
        r, final = Result(), state_type()
        base = stacks.f.base(case)
        status = run(C.byref(bus), base, base + START, C.byref(initial),
                     base + END, C.byref(r), C.byref(final))
        own = snapshot(d, saved, rows, paths, events, final.nzcv, provider)
        dump = stacks.f.main.image.vr.pl.serial
        own.update(result=dump(r), final_state=dump(final), errors=errors,
                   strict=[[status, r.stop, r.missing, r.width]] if status else [],
                   original_state_imported=False)
        return own
    finally:
        if provider is not None:
            provider.close()
        d.main_reader.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--source-only", action="store_true")
    modes.add_argument("--strict-only", action="store_true")
    args = parser.parse_args()
    case = load(args.parent.parent / "input.json.gz")
    case["helper_ranges"] += [[START, END], [0x6B7AC, 0x6B838]]
    case["context_scope"] = "same physical main post-layout ordinary SPRR call"
    base = stacks.f.base(case)
    choices = (False,) if args.strict_only else (True,) if args.source_only else (False, True)
    for selected in choices:
        out = args.parent / "post-layout-sprr" / ("source" if selected else "strict")
        co = out / "C-v1"
        co.mkdir(parents=True, exist_ok=True)
        if (co / "checks.json").exists():
            print(out.name, "saved PASS")
            continue
        ip = out / "input.json.gz"
        if not ip.exists():
            compressed(ip, case)
        assert load(ip) == case
        save(out / "experiment.json", dict(
            hypothesis="current main retains its own state across ordinary SPRR finalization",
            expected="strict first missing vendor action; selected source model uses its own journal",
            reject="assigned completed bank, original RAM into C, invented native register effects",
            source_selected=selected))
        tp = out / "target.json.gz"
        if not tp.exists():
            compressed(tp, original(case, load(args.parent / "target.json.gz"), out, selected))
        cp = co / "C.json.gz"
        if not cp.exists():
            compressed(cp, reference(case, load(args.parent / "C-v1/C.json.gz"), co, selected))
        target, own = load(tp), load(cp)
        assert not own["errors"], own["errors"]
        summary = stacks.init.cpu.compare_state(target, own)
        assert target["post_layout_sprr"] == own["post_layout_sprr"]
        assert not target["accesses"] and not own["accesses"]
        if not selected:
            assert target["strict"] == [[3, base + 0x6B7BC, 0xD51EF100, 0]]
        summary.update(status="PASS", source_selected=selected,
                       source_model=own["post_layout_sprr"],
                       continuation_complete=not bool(target["strict"]))
        save(co / "checks.json", summary)
        print(out.name, "PASS", summary["instructions"], summary["stop"], flush=True)


if __name__ == "__main__":
    main()
