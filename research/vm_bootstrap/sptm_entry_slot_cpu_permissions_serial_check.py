"""Resume the real CPU0 page writer on each recipient's own live stack."""

import argparse
import copy
import ctypes as C
import inspect
from pathlib import Path
import subprocess

import sptm_entry_slot_cpu_map_check as prior
import sptm_permissions_tlb_cpu_check as tlb
import sptm_boot_barriers as barriers
from vnode_reference_check import Action, Bus, U, compressed, load, save

f, dt, live, A = prior.f, prior.dt, prior.prior, prior.A
SOURCE = prior.SOURCE / "reservation/permissions"
State = live.regions.sort.State
START = 0x86EE0
STAGES = [
    ("writer", 0x8767C),
    ("allocator", 0x87F34),
    ("reservation-retype", 0x86C4C),
    ("retype-maintenance", 0x87D24),
    ("retype-return", 0x87FE4),
    ("first-reservation", 0x8832C),
    ("first-mapping", 0x730A8),
    ("cpu-resource-return", 0x896B8),
]


class Result(C.Structure):
    _fields_ = [(k, U) for k in "stop missing width reads writes actions stage returned".split()] + [
        ("status", C.c_uint)
    ]


def fixture():
    c = load(SOURCE / "input.json.gz")
    c.update(
        tlbi_cpu_domain=copy.deepcopy(tlb.cpu_domain.CONTEXT),
        permissions_tlb_post_domain=copy.deepcopy(tlb.cpu_domain.POST_CONTEXT),
        context_scope="same CPU0 resource stack: actual TLBI, writer and allocator returns",
    )
    return c


def track_memory(domain, rows, paths):
    # The original instruction executes the atomic. Its read/write callbacks
    # are two beats at one VA, as for the existing LDSETL tracking rule.
    source = inspect.getsource(live.track_memory)
    assert 'inst.mnemonic != "ldsetl"' in source
    source = source.replace('inst.mnemonic != "ldsetl"', 'inst.mnemonic not in ("ldsetl", "ldaddh")')
    scope = dict(vars(live))
    exec(compile(source, __file__ + ":atomic-access-tracker", "exec"), scope)
    scope["track_memory"](domain, rows, paths)


def original(c, saved, start, end):
    d = live.restore(c, saved, start)
    cpu, base = d.cpu, f.base(c)
    rows, paths, events = [], [], []
    track_memory(d, rows, paths)
    strict = []
    ordering = barriers.SerialDomain(c)
    status = 0
    while (pc := cpu.reg_read(A.UC_ARM64_REG_PC)) != base + end:
        assert len(d.pac_fetches) < 200000 and pc in d.main_words, hex(pc - base)
        op, args = d.main_decoded[pc]
        if op in ("tlbi", "sys", "dsb", "isb", "dmb"):
            word = int.from_bytes(d.main_words[pc], "little")
            kind = 20 if op in ("tlbi", "sys") else 11
            operand = cpu.reg_read(f.rid(9)) if kind == 20 else word
            ev = (
                prior.permissions.dsb_event(pc, word, True)
                if c.get("cpu_resource_dsb")
                and kind == 11
                and prior.permissions.dsb_known(c, pc, word)
                else tlb.cpu_domain.issue_event(c, base, kind, pc, word, operand)
            )
            if c.get("leaf_commit_barrier_domain") and kind == 11 and pc in ordering.sites:
                ev = ordering.event(pc, word, rows)
            events.append(ev)
            if not ev["known"]:
                status = 3
                strict.append([3, pc, word, 0])
                break
        if op in ("pacibsp", "retab"):
            lr, sp = cpu.reg_read(f.rid(30)), cpu.reg_read(A.UC_ARM64_REG_SP)
        cpu.emu_start(pc, 0, count=1)
        if op in ("pacibsp", "retab"):
            kind = 17 if op == "pacibsp" else 18
            value = cpu.reg_read(f.rid(30) if kind == 17 else A.UC_ARM64_REG_PC)
            events.append(dt.event(d, pc, kind, lr, sp, value))
    if end == 0x86C4C and not strict:
        status = 4
        strict = [[4, pc, pc, 0]]
    own = dt.checkpoint(d, saved, rows, paths, events)
    own["architecture"] = dict(own["architecture"], PSTATE=cpu.reg_read(A.UC_ARM64_REG_PSTATE))
    own.update(
        frame=live.cpu_frame(cpu),
        stop=pc,
        instructions=len(d.pac_fetches),
        status=status,
        strict=strict,
    )
    d.main_reader.close()
    return own


def build(out):
    so = out / "reference.so"
    source = Path(__file__).with_suffix(".c").with_name("sptm_entry_slot_cpu_permissions_serial.c")
    cmd = [
        "gcc",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-shared",
        "-fPIC",
        str(source),
        *[
            str(source.parent / name)
            for name in (
                "sptm_entry_slot_cpu_permissions_serial_tables.c",
                "sptm_boot_allocate.c",
                "sptm_page_permissions.c",
                "sptm_boot_retype.c",
                "sptm_boot_restrict.c",
                "sptm_tlb_dispatch.c",
                "sptm_entry_slot_cpu_permissions_serial_maps.c",
            )
        ],
        "-o",
        str(so),
    ]
    p = subprocess.run(cmd, capture_output=True, text=True)
    save(
        out / "build.json",
        dict(command=cmd, returncode=p.returncode, stdout=p.stdout, stderr=p.stderr),
    )
    assert p.returncode == 0, p.stderr
    run = C.CDLL(str(so.resolve())).vm_sptm_entry_slot_cpu_permissions_serial_reference
    run.argtypes = [C.POINTER(Bus), U, U, C.POINTER(State), U, C.POINTER(Result), C.POINTER(State)]
    run.restype = C.c_int
    return run


def reference(c, saved, start, end, run):
    d = live.restore(c, saved, start)
    rows, paths, events, errors = [], [], [], []
    ordering = barriers.SerialDomain(c)

    @Action
    def action(_, kind, pc, operand, value):
        try:
            if kind in (11, 20):
                word = int.from_bytes(d.main_words[pc], "little")
                if c.get("leaf_commit_barrier_domain") and kind == 11 and pc in ordering.sites:
                    event = ordering.event(pc, word, rows)
                    ok = event["known"]
                    if ok:
                        d.cpu.emu_start(pc, 0, count=1)
                elif (
                    c.get("cpu_resource_dsb")
                    and kind == 11
                    and prior.permissions.dsb_known(c, pc, word)
                ):
                    d.cpu.emu_start(pc, 0, count=1)
                    ok, event = True, prior.permissions.dsb_event(pc, word, True)
                else:
                    ok, event = tlb.cpu_domain.step(d.cpu, c, f.base(c), kind, pc, word, operand)
                events.append(event)
                return int(ok)
            modifier = value[0]
            result = dt.pauth_step(d, kind, pc, operand, modifier)
            events.append(dt.event(d, pc, kind, operand, modifier, result))
            value[0] = result
            return 1
        except Exception as exc:
            errors.append([hex(pc), repr(exc)])
            return 0

    bus = live.data_bus(d, rows, paths, errors, action)
    entry = live.regions.state_from(saved["final_state"], State)
    result, final = Result(), State()
    status = run(
        C.byref(bus),
        f.base(c),
        f.base(c) + start,
        C.byref(entry),
        f.base(c) + end,
        C.byref(result),
        C.byref(final),
    )
    serial = f.main.image.vr.pl.serial
    own = dt.checkpoint(d, saved, rows, paths, events)
    own["architecture"] = dict(
        own["architecture"], PSTATE=(saved["architecture"]["PSTATE"] & 0x0FFFFFFF) | (final.nzcv << 28)
    )
    own.update(
        result=serial(result),
        final_state=serial(final),
        errors=errors,
        strict=[[status, result.stop, result.missing, result.width]] if status else [],
        original_state_imported=False,
    )
    d.main_reader.close()
    return own


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=SOURCE / "serial-cpu")
    p.add_argument("--reference-name", default="C-v2")
    p.add_argument("--reference-only", action="store_true")
    p.add_argument("--through", choices=[s[0] for s in STAGES], default=STAGES[-1][0])
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    c = fixture()
    ip = args.output / "input.json.gz"
    if not ip.exists():
        compressed(ip, c)
    assert load(ip) == c
    save(
        args.output / "experiment.json",
        dict(
            hypothesis="same-live-CPU TLBI and explicit synchronous Normal RAM post barriers return through live writer/allocator frames",
            expected="new suffix only, independently restored target/C RAM and known CPU match",
            reject="unmodelled read, unknown hardware, target bytes or registers injected into C",
            old_guest_scopes_reexecuted=0,
            hardware_completion=False,
        ),
    )
    t_saved, c_saved = load(SOURCE / "target.json.gz"), load(SOURCE / "C-v2/C.json.gz")
    start = START
    summaries = []
    for name, end in STAGES:
        out = args.output / name
        out.mkdir(exist_ok=True)
        if name == "reservation-retype":
            c = copy.deepcopy(c)
            c["helper_ranges"] += [[0x87B68, 0x87DE4], [0x8789C, 0x87A74]]
        if name == "retype-maintenance":
            c = dict(c, cpu_resource_dsb=True)
        if name == "first-mapping":
            c = dict(
                c,
                leaf_commit_barrier_domain=copy.deepcopy(barriers.PROFILE),
                barrier_image_base=f.base(c),
            )
        stage_input = out / "input.json.gz"
        if not stage_input.exists():
            compressed(stage_input, c)
        assert load(stage_input) == c
        co = out / args.reference_name
        co.mkdir(exist_ok=True)
        tp, cp = out / "target.json.gz", co / "C.json.gz"
        if args.reference_only:
            assert tp.exists(), tp
        if not tp.exists():
            compressed(tp, original(c, t_saved, start, end))
        t = load(tp)
        print(name, "target", t["instructions"], hex(t["stop"]), flush=True)
        if not cp.exists():
            compressed(cp, reference(c, c_saved, start, end, build(co)))
        own = load(cp)
        summary = prior.cpu_lookup.compare_state(t, own)
        summary.update(
            status="PASS_SAME_CPU_SERIAL_" + name.upper(),
            old_guest_scopes_reexecuted=0,
            source=str(SOURCE),
            start=hex(f.base(c) + start),
            hardware_completion=False,
        )
        save(co / "checks.json", summary)
        summaries.append(dict(name=name, **summary))
        print(summary, flush=True)
        assert not own["errors"], own["errors"]
        t_saved, c_saved, start = t, own, own["result"]["stop"] - f.base(c)
        if name == args.through:
            break
    save(
        args.output / ("checks-" + args.reference_name + ".json"),
        dict(
            status="PASS_CPU0_RESOURCE_SERIAL_CONTINUATION",
            stages=summaries,
            new_original_words=sum(row["instructions"] for row in summaries),
            ordered_accesses=sum(row["accesses"] for row in summaries),
            architecture_events=sum(row["architecture_events"] for row in summaries),
            final_stop=summaries[-1]["stop"],
            mutable_bytes=summaries[-1]["mutable_bytes"],
            original_targets_preserved=True,
            original_target_reexecutions=0 if args.reference_only else None,
            target_RAM_or_CPU_imported_into_C=False,
            old_guest_scopes_reexecuted=0,
            hardware_completion=False,
        ),
    )


if __name__ == "__main__":
    main()
