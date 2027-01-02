"""Continue each physical-slot recipient through local completion and pointer publication."""

import argparse
import ctypes as C
import subprocess
from pathlib import Path

import sptm_main_source_context_check as context
from sptm_entry_slot_compare import memory_runs
from vnode_reference_check import Action, Bus, Read, U, Write, compressed, load, save

regions = context.prior.prior
f = context.fixups
A, uc = f.A, f.uc
PRIOR = context.Q / "sptm-entry-slot-context"
ORDER = context.Q / "sptm-entry-slot-tables/regions"
OUTPUT = context.Q / "sptm-entry-slot-relocate"
BARRIER, START, END = 0x893C4, 0x893D0, 0x896A8
NSHNXS = 0xD503363F
PROFILE = dict(context.PROFILE, nXS_completion="FEAT_XS assumed, all local accesses synchronous")


def completion(case, saved, ordered, bank, opcode):
    """Consume a single issued local invalidation in the synchronous RAM model."""
    base = f.base(case)
    pc = base + BARRIER
    if (
        case["context_software_domain"] != PROFILE
        or opcode != NSHNXS
        or saved["strict"] != [[3, pc, opcode, 0]]
        or saved["software_cpu_bank_after"] != bank
        or saved["context_published"] != 2
        or saved["context_fetch_epoch"] != 2
        or saved["TLBI_issued"] != 1
        or ordered["ordering_completed"] != 2
    ):
        return None
    ops = saved["architecture_events"]
    if len(ops) < 2:
        return None
    tlbi, probe = ops[-2:]
    if (
        tlbi.get("tlbi") != "vmalle1"
        or tlbi.get("issued") != 1
        or tlbi["pc"] != pc - 4
        or tlbi["word"] != 0xD508871F
        or not tlbi["known"]
        or tlbi["before"] != bank
        or tlbi["after"] != bank
        or probe["pc"] != pc
        or probe["word"] != opcode
        or probe["known"]
    ):
        return None
    barriers = [e for e in ordered["architecture_events"] if e.get("barrier") == "dsb"]
    if [(e["scope"], e["completion_epoch"]) for e in barriers] != [("ishst", 1), ("ish", 2)]:
        return None
    reads = ordered["accesses"] + saved["accesses"]
    if len(reads) != 2:
        return None
    for row, offset, reg in zip(reads, (0x89394, 0x893B0), ("ttbr0_el1", "ttbr1_el1"), strict=True):
        mode, site, _, n, raw = row
        if (mode, site, n, int.from_bytes(bytes.fromhex(raw), "little")) != (
            "r",
            base + offset,
            8,
            bank[reg],
        ):
            return None
    return dict(
        pc=pc,
        word=opcode,
        barrier="dsb",
        scope="nshnxs",
        completion_epoch=3,
        issued_at=tlbi["pc"],
        TLBI_issued=1,
        TLBI_completed=1,
        committed_public_accesses=barriers[-1]["committed_public_accesses"] + len(reads),
        committed_public_writes=barriers[-1]["committed_public_writes"],
        hardware_completion=False,
        execution="single-PE synchronous Normal RAM model",
    )


def translate(domain, va):
    root = domain.regs["ttbr1_el1" if va >> 63 else "ttbr0_el1"]
    pa, path = f.mmu.tables.walk(domain.main_reader, root, va)
    if pa is None:
        raise ValueError(f"unmapped VA {va:#x}")
    return pa, path


def restore(case, saved, offset):
    reader, domain = regions.restore_C(case, saved)
    cpu = domain.cpu
    context.materialize(cpu, saved["overlays"])
    pc = f.base(case) + offset
    state = saved.get("frame") or saved["final_state"]
    assert saved.get("stop", saved.get("result", {}).get("stop")) == pc
    for index, value in enumerate(state["x"]):
        cpu.reg_write(f.rid(index), value)
    if "q" in state:
        q = bytes.fromhex(state["q"])
        assert len(q) == 512 and state["pc"] == pc
        for index in range(32):
            cpu.reg_write(
                A.UC_ARM64_REG_Q0 + index, int.from_bytes(q[index * 16 : index * 16 + 16], "little")
            )
    cpu.reg_write(A.UC_ARM64_REG_SP, state["sp"])
    cpu.reg_write(A.UC_ARM64_REG_NZCV, state["nzcv"] << 28)
    cpu.reg_write(A.UC_ARM64_REG_PC, pc)
    return domain


def resume(case, saved, ordered):
    domain = restore(case, saved, BARRIER)
    reader, cpu = domain.main_reader, domain.cpu
    pc = f.base(case) + BARRIER
    bank = context.banks(cpu)
    pa, path = translate(domain, pc)
    raw = reader.read(pa, 4)
    assert raw == domain.main_words[pc] == bytes(cpu.mem_read(pa, 4))
    event = completion(case, saved, ordered, bank, int.from_bytes(raw, "little"))
    if event is None:
        raise ValueError(f"unresolved local barrier at {pc:#x}")
    event.update(fetch_physical=pa, fetch_path=path)
    cpu.reg_write(A.UC_ARM64_REG_PC, pc + 4)
    for step, word in enumerate((0xD5033FDF, 0xD503201F), 1):
        site = pc + 4 * step
        assert domain.main_words[site] == word.to_bytes(4, "little")
        cpu.emu_start(site, 0, count=1)
        assert cpu.reg_read(A.UC_ARM64_REG_PC) == site + 4
    assert context.banks(cpu) == bank
    return domain, event


def record(rows, paths, mode, pc, va, pa, path, data):
    rows.append([mode, pc, va, len(data), data.hex()])
    paths.append(dict(mode=mode, pc=pc, VA=va, PA=pa, bytes=len(data), path=path))


def snapshot(domain, saved, event, rows, paths, flags):
    arch = dict(saved["architecture"])
    arch["PSTATE"] = (arch["PSTATE"] & 0x0FFFFFFF) | (flags << 28)
    bank = context.banks(domain.cpu)
    assert saved["software_cpu_bank_after"] == bank
    return dict(
        overlays=domain.main_reader.state()["overlays"],
        architecture=arch,
        standard_pauth_keys=saved["standard_pauth_keys"],
        software_cpu_bank_after=bank,
        completion=event,
        context_fetch_epoch=saved["context_fetch_epoch"] + 1,
        accesses=rows,
        translated_accesses=paths,
        fetches=domain.pac_fetches,
        modeled_words=1,
        strict=[],
        native_boot_admission=False,
    )


def track_memory(domain, rows, paths):
    reader, cpu = domain.main_reader, domain.cpu
    vr = f.main.image.vr
    decoder = vr.Cs(vr.CS_ARCH_ARM64, vr.CS_MODE_ARM)
    decoder.detail = True
    address = 0
    last_fetch = -1

    def register(inst, number):
        name = inst.reg_name(number)
        if name == "sp":
            return cpu.reg_read(A.UC_ARM64_REG_SP)
        index = {"fp": 29, "lr": 30}.get(name)
        return cpu.reg_read(f.rid(index if index is not None else int(name[1:])))

    def access(u, kind, physical, n, value, _):
        nonlocal address, last_fetch
        pc = u.reg_read(A.UC_ARM64_REG_PC)
        inst = next(decoder.disasm(domain.main_words[pc], pc))
        operand = next((op for op in inst.operands if op.type == 3), None)
        # A vector load or register pair arrives as multiple physical beats.
        # Atomic read/modify/write beats reuse one address.
        if last_fetch == len(domain.pac_fetches) and inst.mnemonic not in ("ldsetl", "ldaddh", "ldseth"):
            va = (address + rows[-1][3]) & f.M
        elif operand is None:
            assert inst.mnemonic == "ldr"
            va = inst.operands[-1].imm & f.M
        else:
            mem = operand.mem
            index = 0
            if mem.index:
                index = register(inst, mem.index)
                if operand.ext in (3, 7):
                    index &= 0xFFFFFFFF
                    if operand.ext == 7 and index >> 31:
                        index -= 1 << 32
                index <<= operand.shift.value
            va = (register(inst, mem.base) + mem.disp + index) & f.M
        address = va
        last_fetch = len(domain.pac_fetches)
        pa, path = translate(domain, va)
        assert physical == pa, (hex(pc), hex(va), hex(pa), hex(physical))
        if kind == uc.UC_MEM_READ:
            data = reader.read(pa, n)
            assert bytes(u.mem_read(pa, n)) == data
            mode = "r"
        else:
            data = (value & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
            reader.write(pa, data)
            mode = "w"
        record(rows, paths, mode, pc, va, pa, path, data)

    cpu.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, access)


def cpu_frame(cpu):
    return dict(
        pc=cpu.reg_read(A.UC_ARM64_REG_PC),
        sp=cpu.reg_read(A.UC_ARM64_REG_SP),
        x=[cpu.reg_read(f.rid(i)) for i in range(31)],
        nzcv=cpu.reg_read(A.UC_ARM64_REG_NZCV) >> 28,
        q=b"".join(
            cpu.reg_read(A.UC_ARM64_REG_Q0 + i).to_bytes(16, "little") for i in range(32)
        ).hex(),
    )


def original(case, saved, ordered):
    domain, event = resume(case, saved, ordered)
    cpu = domain.cpu
    base = f.base(case)
    rows, paths = [], []
    track_memory(domain, rows, paths)
    while (pc := cpu.reg_read(A.UC_ARM64_REG_PC)) != base + END:
        assert START <= pc - base < END or 0x89C40 <= pc - base < 0x89CDC, hex(pc)
        assert len(domain.pac_fetches) < 4096, hex(pc)
        try:
            cpu.emu_start(pc, 0, count=1)
        except uc.UcError as exc:
            raise RuntimeError((hex(pc), domain.main_decoded[pc], str(exc))) from exc
    frame = cpu_frame(cpu)
    result = snapshot(domain, saved, event, rows, paths, frame["nzcv"])
    result.update(stop=pc, frame=frame, instructions=len(domain.pac_fetches), status=0)
    domain.main_reader.close()
    return result


def fixture(prior=PRIOR):
    case = load(prior / "input.json.gz")
    assert case["context_software_domain"] == context.PROFILE
    case.update(
        context_software_domain=PROFILE,
        native_boot_admission=False,
        context_scope="resume at 893C4, synchronous completion, ISB and region rebasing to BL 72924",
    )
    case["helper_ranges"] += [[0x8942C, END + 4], [0x89C40, 0x89CDC]]
    return case


class Result(C.Structure):
    _fields_ = [(key, U) for key in "stop missing width reads writes converted".split()] + [
        ("status", C.c_uint)
    ]


def reference(case, out, *, prior=PRIOR, order=ORDER):
    so = out / "reference.so"
    cmd = [
        "gcc",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-O2",
        "-shared",
        "-fPIC",
        str(context.HERE / "sptm_entry_slot_relocate.c"),
        "-o",
        str(so),
    ]
    subprocess.run(cmd, check=True)
    lib = C.CDLL(str(so.resolve()))
    run = lib.vm_sptm_entry_slot_relocate_reference
    state = regions.sort.State
    run.argtypes = [C.POINTER(Bus), U, U, C.POINTER(state), C.POINTER(Result), C.POINTER(state)]
    saved = load(prior / "C-v1/C.json.gz")
    ordered = load(order / "C-v1/ordering/C.json.gz")
    domain, event = resume(case, saved, ordered)
    rows, paths, errors = [], [], []

    @Action
    def action(_, kind, pc, operand, value):
        errors.append(["unexpected action", kind, hex(pc)])
        return 0

    bus = data_bus(domain, rows, paths, errors, action)
    entry = regions.state_from(saved["final_state"], state)
    final, result = state(), Result()
    base = f.base(case)
    status = run(C.byref(bus), base, base + START, C.byref(entry), C.byref(result), C.byref(final))
    assert status == result.status and not errors, errors
    serial = f.main.image.vr.pl.serial
    own = snapshot(domain, saved, event, rows, paths, final.nzcv)
    own.update(result=serial(result), final_state=serial(final), original_state_imported=False)
    domain.main_reader.close()
    return own


def data_bus(domain, rows, paths, errors, action):
    reader = domain.main_reader

    @Read
    def read(_, pc, va, n, value):
        try:
            pa, path = translate(domain, va)
            data = reader.read(pa, n)
            value[0] = int.from_bytes(data, "little")
            record(rows, paths, "r", pc, va, pa, path, data)
            return 1
        except Exception as exc:
            errors.append([hex(pc), hex(va), str(exc)])
            return 0

    @Write
    def write(_, pc, va, n, value):
        try:
            pa, path = translate(domain, va)
            data = (value & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
            domain.write_physical(pa, data)
            record(rows, paths, "w", pc, va, pa, path, data)
            return 1
        except Exception as exc:
            errors.append([hex(pc), hex(va), str(exc)])
            return 0

    return Bus(None, read, read, write, action)


def publications(case, path, saved):
    from sptm_main_page_inventory import Snapshot, PAGE

    memory = Snapshot(path)
    root = saved["software_cpu_bank_after"]["ttbr1_el1"]
    base = f.base(case)
    reads = {
        pc - base: int.from_bytes(bytes.fromhex(raw), "little")
        for mode, pc, _, _, raw in saved["accesses"]
        if mode == "r"
    }
    writes = [
        (va - base, int.from_bytes(bytes.fromhex(raw), "little"))
        for mode, _, va, _, raw in saved["accesses"]
        if mode == "w"
    ]
    frame = saved.get("frame") or saved["final_state"]
    delta = (frame["x"][25] - reads[0x89494]) & f.M
    sources = [reads[0x893D0], saved["entry_sparse_pa"]]
    sources.extend((reads[pc] - delta) & f.M for pc in (0x89490, 0x89500, 0x89564, 0x895C8, 0x89630))
    offsets = [0x594E0, 0x594D0, 0x5B820, 0x594E8, 0x59AF0, 0x582B8, 0x59250, 0x59218]
    assert [off for off, _ in writes] == offsets
    result = []
    for index, (off, va) in enumerate(writes):
        assert int.from_bytes(memory.read(f.pa(case, off), 8), "little") == va
        row = dict(slot=hex(off), va=hex(va))
        if index < len(sources):
            slot, page = memory.leaf(root, va)
            physical = page + (va & (PAGE - 1))
            assert physical == sources[index], (hex(off), hex(physical), hex(sources[index]))
            row.update(leaf=hex(slot), physical=hex(physical))
        else:
            length = reads[0x89628] - reads[0x89630]
            assert va == writes[-2][1] + length
            row.update(relative_to="0x59250", delta=hex(length))
        result.append(row)
    return result


def compare(case, target, out, *, prior=PRIOR, order=ORDER):
    out.mkdir(exist_ok=True)
    cp = out / "C.json.gz"
    if not cp.exists():
        compressed(cp, reference(case, out, prior=prior, order=order))
    own = load(cp)
    r, state, frame = own["result"], own["final_state"], target["frame"]
    assert r["status"] == 0 and r["stop"] == target["stop"] == f.base(case) + END, r
    assert (
        r["converted"] == 7
        and r["writes"] == 8
        and r["reads"] + r["writes"] == len(target["accesses"])
    )
    for key in (
        "completion",
        "accesses",
        "translated_accesses",
        "architecture",
        "standard_pauth_keys",
        "context_fetch_epoch",
        "software_cpu_bank_after",
        "strict",
    ):
        assert own[key] == target[key], key
    assert own["fetches"] == target["fetches"][:2]
    assert memory_runs(own["overlays"]) == memory_runs(target["overlays"])
    for index, value in enumerate(state["x"]):
        if state["known_mask"] >> index & 1:
            assert frame["x"][index] == value, index
    for key in ("sp", "nzcv"):
        assert state[key + "_known"] and state[key] == frame[key], key
    before = load(prior / "target.json.gz")
    assert before["frame"]["q"] == frame["q"]
    ordered = load(order / "ordering-target.json.gz")
    bank = before["software_cpu_bank_after"]
    for sample, profile in [
        (dict(before, TLBI_issued=0), PROFILE),
        (dict(before, architecture_events=before["architecture_events"][:-2]), PROFILE),
        (before, dict(PROFILE, processing_elements=2)),
        (before, dict(PROFILE, commit="asynchronous")),
    ]:
        assert (
            completion(dict(case, context_software_domain=profile), sample, ordered, bank, NSHNXS)
            is None
        )
    target["entry_sparse_pa"] = before["frame"]["x"][22]
    own["entry_sparse_pa"] = load(prior / "C-v1/C.json.gz")["final_state"]["x"][22]
    products = publications(case, cp.parent.parent / "target.json.gz", target)
    assert products == publications(case, cp, own)
    summary = dict(
        status="PASS_PHYSICAL_SLOT_RELOCATION",
        stop=hex(r["stop"]),
        new_original_words=target["instructions"],
        modeled_words=target["modeled_words"],
        completion=target["completion"],
        negative_controls=4,
        result=r,
        ordered_accesses=len(target["accesses"]),
        known_mask=hex(state["known_mask"]),
        mutable_physical_bytes=sum(len(v["data"]) // 2 for v in own["overlays"]),
        publications=products,
        original_state_imported_into_C=False,
        native_boot_admission=False,
    )
    save(out / "checks.json", summary)
    print(summary["status"], r, products)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--prior", type=Path, default=PRIOR)
    parser.add_argument("--order", type=Path, default=ORDER)
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    case = fixture(args.prior)
    assert load(args.prior / "C-v1/checks.json")["status"] == "PASS_PHYSICAL_SLOT_CONTEXT"
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    tp = out / "target.json.gz"
    if not tp.exists():
        saved = load(args.prior / "target.json.gz")
        ordered = load(args.order / "ordering-target.json.gz")
        compressed(tp, original(case, saved, ordered))
    target = load(tp)
    print("CPU", hex(target["stop"]), target["instructions"], len(target["accesses"]))
    if not args.targets_only:
        compare(case, target, out / "C-v1", prior=args.prior, order=args.order)


if __name__ == "__main__":
    main()
