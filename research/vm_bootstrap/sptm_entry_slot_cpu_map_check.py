"""Continue the first CPU resource reservation on the J717AP topology branch."""

import argparse
import ctypes as C
from pathlib import Path
import subprocess

import sptm_entry_slot_cpu_check as cpu_lookup
import sptm_permissions_tlb_relocated_check as permissions
from vnode_reference_check import Action, Bus, Invoke, U, compressed, load, save

prior, dt, f, A = cpu_lookup.prior, cpu_lookup.dt, cpu_lookup.f, cpu_lookup.A
SOURCE = cpu_lookup.OUTPUT / "j717ap-cpus"
START, PERMISSION = 0x730A4, 0x877A8


def original(case, saved, start):
    base = f.base(case)
    domain = prior.restore(case, saved, start)
    cpu, reader = domain.cpu, domain.main_reader
    rows, paths, events = [], [], []
    prior.track_memory(domain, rows, paths)

    def new_page(u, kind, address, n, value, _):
        # Only the CPU transport is extended. Every read still needs
        # produced bytes in LoaderBacking and an independent page walk.
        assert kind == f.uc.UC_MEM_WRITE_UNMAPPED
        reader._bounds(address, n)
        page = address & ~0xFFF
        u.mem_map(page, 0x1000)
        return True

    cpu.hook_add(f.uc.UC_HOOK_MEM_WRITE_UNMAPPED, new_page)
    while True:
        pc = cpu.reg_read(A.UC_ARM64_REG_PC)
        if start == START and pc == base + PERMISSION:
            assert cpu.reg_read(f.rid(30)) == base + 0x8767C
            strict = [4, pc, pc, 0]
            break
        assert len(domain.pac_fetches) < 20000 and pc in domain.main_words, hex(pc - base)
        op, args = domain.main_decoded[pc]
        if op in ("dsb", "isb", "tlbi", "sys"):
            word = int.from_bytes(domain.main_words[pc], "little")
            pa, _ = prior.translate(domain, pc)
            assert reader.read(pa, 4) == domain.main_words[pc]
            if op in ("tlbi", "sys"):
                events.append(
                    dict(kind=20, pc=pc, operand=cpu.reg_read(f.rid(9)), word=word, known=False)
                )
                strict = [3, pc, word, 0]
                break
            assert permissions.dsb_known(case, pc, word)
            events.append(permissions.dsb_event(pc, word, True))
        if op in ("pacibsp", "retab"):
            lr, sp = cpu.reg_read(f.rid(30)), cpu.reg_read(A.UC_ARM64_REG_SP)
        try:
            cpu.emu_start(pc, 0, count=1)
        except Exception as exc:
            raise RuntimeError((hex(pc - base), op, args, len(rows))) from exc
        if op in ("pacibsp", "retab"):
            kind = 17 if op == "pacibsp" else 18
            value = cpu.reg_read(f.rid(30) if kind == 17 else A.UC_ARM64_REG_PC)
            events.append(dt.event(domain, pc, kind, lr, sp, value))
    frame = prior.cpu_frame(cpu)
    state = dt.checkpoint(domain, saved, rows, paths, events)
    state["architecture"] = dict(state["architecture"], PSTATE=cpu.reg_read(A.UC_ARM64_REG_PSTATE))
    state.update(
        frame=frame, stop=pc, instructions=len(domain.pac_fetches), status=strict[0], strict=[strict]
    )
    reader.close()
    return state


class Result(C.Structure):
    _fields_ = [
        (name, U)
        for name in "stop missing width reads writes actions reservations commits mappings".split()
    ] + [("status", C.c_uint)]


def build(out):
    sources = [
        prior.context.HERE / f"sptm_{name}.c"
        for name in ("entry_slot_cpu_map", "boot_tables", "boot_allocate", "page_permissions")
    ]
    dest = out / "reserve.so"
    subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-fPIC",
            "-shared",
            "-Wl,--no-undefined",
            *map(str, sources),
            "-o",
            str(dest),
        ],
        check=True,
    )
    run = C.CDLL(str(dest.resolve())).vm_sptm_entry_slot_cpu_map_reference
    state = prior.regions.sort.State
    run.argtypes = [C.POINTER(Bus), U, U, C.POINTER(state), C.POINTER(Result), C.POINTER(state)]
    return run


def compare(case, root, target, out, *, lookup_reference="C-v2"):
    out.mkdir(exist_ok=True)
    cp = out / "C.json.gz"
    if not cp.exists():
        saved = load(root / lookup_reference / "C.json.gz")
        run = build(out)
        domain = prior.restore(case, saved, START)
        compressed(cp, cpu_lookup.reference(case, saved, run, domain, START, Result()))
    own = load(cp)
    summary = cpu_lookup.compare_state(target, own)
    state, result = own["final_state"], own["result"]
    base = f.base(case)
    assert (result["reservations"], result["commits"], result["mappings"]) == (1, 0, 0)
    assert result["stop"] == base + PERMISSION and result["status"] == 4
    assert state["known_mask"] & 0x40000003 == 0x40000003
    assert state["x"][30] == base + 0x8767C
    # Check actual physical coverage independently of the virtual zero loop.
    cleared = []
    for row, walk in zip(own["accesses"], own["translated_accesses"], strict=True):
        mode, pc, va, n, data = row
        if mode == "w" and 0x6BAC0 <= pc - base <= 0x6BAFC:
            assert n == 8 and data == "00" * n
            assert va == state["x"][0] + len(cleared) * n
            cleared.append(walk["PA"])
    assert cleared and cleared[0] % 0x4000 == 0
    assert cleared == list(range(cleared[0], cleared[0] + 0x4000, 8))
    summary.update(
        status="PASS_CPU_RESERVATION_TO_ALLOCATOR_CALL",
        cleared_physical=hex(cleared[0]),
        cleared_bytes=8 * len(cleared),
        permission_argument_va=hex(state["x"][0]),
        attribute=state["x"][1],
        return_pc=hex(state["x"][30]),
        sp=hex(state["sp"]),
    )
    save(out / "checks.json", summary)
    print(summary["status"], summary["cleared_physical"], summary["known_mask"])


def permission_reference(case, saved, out):
    lib = permissions.build(out)
    domain = prior.restore(case, saved, PERMISSION)
    rows, paths, events, strict, errors = [], [], [], [], []
    helper = dict(
        domain=domain, helper_words=domain.main_words, helper_events=events, helper_strict=strict
    )

    @Action
    def action(_, kind, pc, operand, result):
        try:
            if kind in (11, 20):
                return int(permissions.extra_action(kind, pc, operand, result, helper))
            modifier = result[0]
            value = dt.pauth_step(domain, kind, pc, operand, modifier)
            events.append(dt.event(domain, pc, kind, operand, modifier, value))
            result[0] = value
            return 1
        except Exception as exc:
            errors.append([hex(pc), repr(exc)])
            return 0

    bus = prior.data_bus(domain, rows, paths, errors, action)
    entry = prior.regions.state_from(saved["final_state"], permissions.State)
    helper.update(helper_bus=bus, helper_invoke=Invoke(), helper_frame=saved["final_state"])
    result, final = permissions.rawcall(
        lib, helper, state=entry, entry=f.base(case) + PERMISSION, ret=entry.x[30]
    )
    assert not errors, errors
    serial = f.main.image.vr.pl.serial
    own = dt.checkpoint(domain, saved, rows, paths, events)
    own.update(
        result=serial(result), final_state=serial(final), strict=strict, original_state_imported=False
    )
    pstate = (saved["architecture"]["PSTATE"] & 0x0FFFFFFF) | (final.nzcv << 28)
    own["architecture"] = dict(own["architecture"], PSTATE=pstate)
    domain.main_reader.close()
    return own


def permission_stage(case, root, args):
    out = root / "permissions"
    out.mkdir(exist_ok=True)
    case = dict(
        case,
        software_dsb_domain=permissions.SOFTWARE_DSB,
        context_scope="live allocator call to page writer and translation maintenance request",
    )
    case["helper_ranges"] = case["helper_ranges"] + [[PERMISSION, 0x8789C], [0x86C4C, 0x86F88]]
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    tp = out / "target.json.gz"
    if not tp.exists():
        compressed(tp, original(case, load(root / "target.json.gz"), PERMISSION))
    target = load(tp)
    print("page writer", hex(target["stop"]), target["instructions"], len(target["accesses"]))
    if args.targets_only:
        return
    co = out / args.permissions_reference
    cp = co / "C.json.gz"
    if not cp.exists():
        saved = load(root / args.reference_name / "C.json.gz")
        compressed(cp, permission_reference(case, saved, co))
    own = load(cp)
    summary = cpu_lookup.compare_state(target, own)
    r = own["result"]
    assert r["callee_joined"] and r["status"] == 3 and not r["dispatch"]["emitted"]
    assert own["architecture_events"][-1]["kind"] == 20
    summary.update(status="PASS_CPU_ALLOCATOR_TO_MAINTENANCE_REQUEST", hardware_completion=False)
    save(co / "checks.json", summary)
    print(summary["status"], summary["known_mask"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=SOURCE)
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-name", default="C-v1")
    parser.add_argument("--permissions-reference", default="C-v2")
    parser.add_argument("--lookup-reference", default="C-v2")
    args = parser.parse_args()
    root = args.root
    assert load(root / args.lookup_reference / "checks.json")["status"] in (
        "PASS_J717AP_CPU_RANGES", "PASS_IO_BOOT_CPU_LOOKUP")
    out = root / "reservation"
    out.mkdir(exist_ok=True)
    case = load(root / "input.json.gz")
    case["helper_ranges"] += [[0x8829C, 0x883A0]]
    case["context_scope"] = "first CPU resource reservation through allocator BL87678"
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    tp = out / "target.json.gz"
    if not tp.exists():
        compressed(tp, original(case, load(root / "target.json.gz"), START))
    target = load(tp)
    print("reservation", hex(target["stop"]), target["instructions"], len(target["accesses"]))
    if not args.targets_only and not (out / args.reference_name / "checks.json").exists():
        compare(case, root, target, out / args.reference_name,
                lookup_reference=args.lookup_reference)
    permission_stage(case, out, args)


if __name__ == "__main__":
    main()
