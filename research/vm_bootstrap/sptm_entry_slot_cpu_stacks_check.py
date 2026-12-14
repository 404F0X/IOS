"""Allocate boot CPU stacks from the live physical-slot allocator and MMU."""

import argparse
import ctypes as C
from pathlib import Path
import subprocess

import sptm_entry_slot_cpu_permissions_serial_check as serial
import sptm_entry_slot_cpu_init_check as init
import sptm_restrict_tlb_cpu_check as restrict
from vnode_reference_check import Action, Bus, U, compressed, load, save

live, dt, f, A = serial.live, serial.dt, serial.f, serial.A
SOURCE = init.SOURCE.parent / "cpu-init"
TPIDR = (3, 4, 13, 0, 2)
STAGES = (("first-page", 0x896C0, 0x89714), ("all-stacks", 0x89714, 0x74F90))
STORE = 0x896C4
ATOMIC = 0x87918
ATOMIC_WORD = 0x78380109
STORAGE = "single-PE TPIDR_EL2 register storage"


def fixture(source):
    case = load(source / "input.json.gz")
    case.update(
        restrict_tlb_post_domain=restrict.POST,
        thread_pointer_domain=STORAGE,
        context_scope="boot CPU per-slot stacks, single-PE synchronous RAM",
    )
    case["helper_ranges"] += [[0x896C0, 0x89A90], [0x89CDC, 0x89D10]]
    return case


def restore(case, saved, start):
    domain = live.restore(case, saved, start)
    if "tpidr_el2" in domain.regs:
        domain.cpu.cpr_write(*TPIDR, domain.regs["tpidr_el2"])
        assert domain.cpu.cpr_read(*TPIDR) == domain.regs["tpidr_el2"]
    return domain


def store_pointer(d, pc, value):
    assert d.c["thread_pointer_domain"] == STORAGE
    assert pc == f.base(d.c) + STORE and d.main_words[pc].hex() == "58d01cd5"
    pa, path = live.translate(d, pc)
    word = d.main_reader.read(pa, 4)
    assert word == d.main_words[pc]
    d.cpu.cpr_write(*TPIDR, value)
    d.regs["tpidr_el2"] = d.cpu.cpr_read(*TPIDR)
    assert d.regs["tpidr_el2"] == value
    return dict(
        kind=13,
        pc=pc,
        word=int.from_bytes(word, "little"),
        operand=value,
        physical=pa,
        path=path,
        execution=STORAGE,
    )


def control_event(d, kind, pc, word, operand):
    c = d.c
    base = f.base(c)
    if pc == base + ATOMIC:
        assert kind == 11 and word == operand == ATOMIC_WORD
        assert c["software_dsb_domain"] == serial.prior.permissions.SOFTWARE_DSB
        return dict(
            kind=kind, pc=pc, word=word, operand=operand, known=True, execution="single-PE LDADDH"
        )
    if pc - base in restrict.POST_WORDS:
        return restrict.event(c, base, kind, pc, word, operand)
    if serial.prior.permissions.dsb_known(c, pc, word):
        return serial.prior.permissions.dsb_event(pc, word, True)
    return serial.tlb.cpu_domain.issue_event(c, base, kind, pc, word, operand)


def snapshot(d, saved, rows, paths, events, flags):
    result = dt.checkpoint(d, saved, rows, paths, events)
    registers = dict(saved["architecture"]["registers"])
    if "tpidr_el2" in d.regs:
        assert d.cpu.cpr_read(*TPIDR) == d.regs["tpidr_el2"]
        registers["tpidr_el2"] = d.regs["tpidr_el2"]
    result["architecture"] = dict(
        saved["architecture"],
        registers=registers,
        PSTATE=(saved["architecture"]["PSTATE"] & 0x0FFFFFFF) | (flags << 28),
    )
    d.main_reader.close()
    return result


def original(case, saved, start, end, *, register_read=None):
    d = restore(case, saved, start)
    cpu, base = d.cpu, f.base(case)
    rows, paths, events = [], [], []
    live.track_memory(d, rows, paths)

    def new_page(u, kind, address, n, value, _):
        assert kind == f.uc.UC_MEM_WRITE_UNMAPPED
        d.main_reader._bounds(address, n)
        u.mem_map(address & ~4095, 4096)
        return True

    cpu.hook_add(f.uc.UC_HOOK_MEM_WRITE_UNMAPPED, new_page)
    strict = []
    while (pc := cpu.reg_read(A.UC_ARM64_REG_PC)) != base + end:
        assert len(d.pac_fetches) < 250000 and pc in d.main_words, hex(pc - base)
        op, args = d.main_decoded[pc]
        if op == "mrs" and register_read is not None:
            word = int.from_bytes(d.main_words[pc], "little")
            events.append(register_read(d, pc, word))
            continue
        if pc == base + STORE:
            # The EL1 software CPU handles this EL2 register as an explicit
            # storage projection. Its instruction fetch is checked separately.
            events.append(store_pointer(d, pc, cpu.reg_read(f.rid(24))))
            cpu.reg_write(A.UC_ARM64_REG_PC, pc + 4)
            continue
        if op in ("sys", "tlbi", "dsb", "dmb", "isb") or pc == base + ATOMIC:
            word = int.from_bytes(d.main_words[pc], "little")
            kind = 20 if op in ("sys", "tlbi") else 11
            operand = cpu.reg_read(f.rid(9)) if kind == 20 else word
            ev = control_event(d, kind, pc, word, operand)
            events.append(ev)
            if not ev["known"]:
                strict = [[3, pc, word, 0]]
                break
        if op in ("pacibsp", "retab"):
            lr, sp = cpu.reg_read(f.rid(30)), cpu.reg_read(A.UC_ARM64_REG_SP)
        try:
            cpu.emu_start(pc, 0, count=1)
        except Exception as exc:
            raise RuntimeError((hex(pc - base), op, args, len(rows))) from exc
        if op in ("pacibsp", "retab"):
            kind = 17 if op == "pacibsp" else 18
            value = cpu.reg_read(f.rid(30) if kind == 17 else A.UC_ARM64_REG_PC)
            events.append(dt.event(d, pc, kind, lr, sp, value))
            if pc == base + 0x89A8C:
                pc = value
                break
    frame = live.cpu_frame(cpu)
    t = snapshot(d, saved, rows, paths, events, frame["nzcv"])
    t.update(
        frame=frame,
        stop=pc,
        status=3 if strict else 0,
        strict=strict,
        instructions=len(d.pac_fetches),
        projected_register_stores=sum(e["kind"] == 13 for e in events),
    )
    return t


class Result(C.Structure):
    _fields_ = [
        (name, U)
        for name in ("stop missing width reads writes actions allocations rows q0_zeroed").split()
    ] + [("status", C.c_uint), ("returned", C.c_uint)]


def build(out):
    here = Path(__file__).resolve().parent
    sources = [
        "entry_slot_cpu_stacks",
        "cpu_page_allocate",
        "boot_allocate",
        "boot_restrict",
        "permissions_tlb",
        "page_permissions",
        "tlb_dispatch",
    ]
    dest = out / "reference.so"
    subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-shared",
            "-fPIC",
            "-Wl,--no-undefined",
            *(str(here / f"sptm_{name}.c") for name in sources),
            "-o",
            str(dest),
        ],
        check=True,
    )
    run = C.CDLL(str(dest.resolve())).vm_sptm_cpu_stacks
    run.argtypes = [
        C.POINTER(Bus),
        U,
        U,
        C.POINTER(serial.State),
        U,
        C.POINTER(Result),
        C.POINTER(serial.State),
    ]
    return run


def reference(case, saved, start, end, run, *, result_type=Result, pointer_action=None,
              register_read=None):
    d = restore(case, saved, start)
    base = f.base(case)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, value):
        try:
            if kind == 12 and register_read is not None:
                event = register_read(d, pc, operand)
                events.append(event)
                value[0] = event["value"]
                return 1
            if kind == 13:
                events.append(store_pointer(d, pc, operand))
                return 1
            if kind in (11, 20):
                word = int.from_bytes(d.main_words[pc], "little")
                event = control_event(d, kind, pc, word, operand)
                events.append(event)
                if not event["known"]:
                    return 0
                if kind == 20:
                    d.cpu.reg_write(f.rid(9), operand)
                if pc != base + ATOMIC:
                    d.cpu.emu_start(pc, 0, count=1)
                    assert d.cpu.reg_read(A.UC_ARM64_REG_PC) == pc + 4
                return 1
            if kind in (21, 23) and pointer_action is not None:
                event = pointer_action(d, pc, kind, operand, value[0])
                events.append(event)
                value[0] = event["value"]
                return 1
            modifier = value[0]
            result = dt.pauth_step(d, kind, pc, operand, modifier)
            events.append(dt.event(d, pc, kind, operand, modifier, result))
            value[0] = result
            return 1
        except Exception as exc:
            errors.append([hex(pc), repr(exc)])
            return 0

    bus = live.data_bus(d, rows, paths, errors, action)
    entry = live.regions.state_from(saved["final_state"], serial.State)
    result, final = result_type(), serial.State()
    status = run(
        C.byref(bus), base, base + start, C.byref(entry), base + end, C.byref(result), C.byref(final)
    )
    dump = f.main.image.vr.pl.serial
    own = snapshot(d, saved, rows, paths, events, final.nzcv)
    own.update(
        result=dump(result),
        final_state=dump(final),
        errors=errors,
        strict=[[status, result.stop, result.missing, result.width]] if status else [],
        original_state_imported=False,
    )
    return own


def compare(case, parent, out, start, end, target):
    co = out / "C-v1"
    co.mkdir(exist_ok=True)
    if (co / "checks.json").exists():
        print(out.name, "saved PASS")
        return
    cp = co / "C.json.gz"
    if not cp.exists():
        saved = load(parent / "C-v1/C.json.gz")
        compressed(cp, reference(case, saved, start, end, build(co)))
    own = load(cp)
    r = own["result"]
    print("reference", r, own["errors"][:2], flush=True)
    assert not own["errors"], own["errors"][:2]
    summary = init.cpu.compare_state(target, own)
    base = f.base(case)
    assert r["stop"] == base + end and not r["status"]
    assert r["q0_zeroed"] == 1
    initial = load(parent / "target.json.gz")["frame"]
    assert target["frame"]["q"] == "00" * 16 + initial["q"][32:]
    assert target["architecture"]["registers"]["tpidr_el2"] == base + 0x9C030
    first = start == STAGES[0][1]
    assert (r["allocations"], r["rows"], r["returned"]) == ((1, 0, 0) if first else (64, 10, 1))
    writes = {}
    for m, pc, va, n, raw in own["accesses"]:
        if m == "w":
            writes.setdefault(pc - base, []).append((va, int.from_bytes(bytes.fromhex(raw), "little")))
    kinds = [value for _, value in writes[0x87544]]
    expected = [1, 2, 1, 2, 1, 0x22] * 10 + [1, 2, 1, 2, 1]
    assert kinds == (expected[:1] if first else expected[1:])
    counters = [value for _, value in writes[0x874DC]]
    assert counters == list(range(counters[0], counters[0] + len(kinds)))
    assert sum(e["kind"] == 20 for e in own["architecture_events"]) == len(kinds)
    summary.update(
        status="PASS",
        kinds=kinds,
        pool_used_after=counters[-1],
        tpidr_el2=hex(base + 0x9C030),
        storage_projection=target["projected_register_stores"],
        native_hardware_completion=False,
    )
    if not first:
        rows = []
        for i in range(10):
            record = base + 0x9C030 + i * 0xE40
            row = {}
            for name, site, field in (
                ("stack", 0x89784, 0x420),
                ("monitor_sp", 0x8985C, 0x428),
                ("context", 0x896EC, 0x430),
            ):
                address, value = writes[site][i]
                assert address == record + field
                row[name] = hex(value)
            assert writes[0x896F4][i] == (base + 0x59280 + i * 8, record + 0x438)
            rows.append(dict(index=i, record=hex(record), **row))
        assert writes[0x89A68] == [(base + 0xA53F8, 0x37F)]
        assert writes[0x89A60][0][1] == writes[0x89A40][0][1] + 0x4000
        summary.update(
            cpu_rows=rows,
            shared=[hex(writes[pc][0][1]) for pc in (0x899C0, 0x89A40, 0x89A60)],
            phase=hex(writes[0x89A68][0][1]),
            main_return=hex(target["stop"]),
        )
    save(co / "checks.json", summary)
    print(out.name, "PASS", summary["instructions"], summary["mutable_bytes"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=SOURCE)
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--through", choices=[s[0] for s in STAGES], default=STAGES[-1][0])
    args = parser.parse_args()
    case = fixture(args.parent)
    root = args.parent / "stacks"
    root.mkdir(exist_ok=True)
    ip = root / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    parent = args.parent
    for name, start, end in STAGES:
        out = root / name
        out.mkdir(exist_ok=True)
        tp = out / "target.json.gz"
        if not tp.exists():
            t = original(case, load(parent / "target.json.gz"), start, end)
            compressed(tp, t)
        else:
            t = load(tp)
        print(
            name,
            "target",
            hex(t["stop"] - f.base(case)),
            t["instructions"],
            len(t["accesses"]),
            t["strict"],
            flush=True,
        )
        if not args.targets_only:
            compare(case, parent, out, start, end, t)
        if name == args.through or t["strict"]:
            break
        parent = out


if __name__ == "__main__":
    main()
