"""Continue active XNU kvtophys with an explicit AP EL1 translation context."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

import pmap_bootstrap_cpu_check as cpu
from pmap_bootstrap_cpu_check import B, KC, load, save, compressed, memory, pte, group, phys
from early_map_zone_check import section
from research.ane_ap_notify import mmu_at
from sptm_tlbi_cpu_probe import ENCODINGS, PAGE, uc, A

ENTRY = cpu.DAIF
AT = ENTRY + 8
DATA = B + 0xAB4B000
TOPOLOGY = B + 0x814ED38
NAME = "active-ap-kvtophys"
PAR = (3, 0, 7, 4, 0)
GPRS = (A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X1, A.UC_ARM64_REG_X2)
PARENTS = ("pmap-bootstrap-phystokv", "pmap-bootstrap-defaults/phystokv")


def resume_frame(parent, own, version, name):
    if own:
        c = load(parent / version / "own-input.json.gz")
        prior = load(parent / version / (name + "-C.json.gz"))
        f = prior["state"]["cpu"]
        c.update(
            registers=f["x"],
            sp=f["sp"],
            initial_nzcv=f["nzcv"] << 28,
            initial_q=struct.pack("<64Q", *f["q"]).hex(),
            origin=prior["state"]["origin"],
            known_mask=f["known_mask"],
            nzcv_known=f["nzcv_known"],
            q_known=f["q_known"],
            q_known_mask=prior["state"]["q_known_mask"],
            unknown_memory=prior["unknown_memory"],
        )
        retained = set(c["retained_verified_bytes"])
        retained.update(a + j for m, pc, a, n, *_ in prior["accesses"] if m == "w" for j in range(n))
        c["retained_verified_bytes"] = sorted(retained)
    else:
        c = load(parent / "input.json.gz")
        prior = load(parent / (name + "-target.json.gz"))
        f = prior["strict_before_frame"]
        c.update(registers=f["x"], sp=f["sp"], initial_nzcv=f["nzcv"] << 28, initial_q=f["q"])
    c["blocks"] = prior["blocks"]
    return c, prior


def resume(parent, own):
    c, prior = resume_frame(parent, own, "C-v2", cpu.NAME)
    assert prior["strict"] == [[3, ENTRY, 0xD53B4222, 0]]
    c.update(name=NAME, entry=ENTRY)
    assert c["registers"][0] == DATA + 0x10
    return c


def placement(q, out):
    """Select the two pages actually backed by the pinned loader's KC slices."""
    receipt = out / "placement.json"
    if receipt.exists():
        return load(receipt)
    plan = load(q / "sptm-loader-plan/large-prefix.json")
    assert not plan["text_patching"] and not plan["native_boot_admission"]
    result = dict(source=plan["source_function"], commit=plan["source_commit"], native_mapping=False)
    for part, va in (("BootKC-rx", ENTRY), ("BootKC-rw", DATA)):
        page = va & -PAGE
        image_offset = page - plan["images"]["BootKC"]["vmin"]
        source = plan["parts"][part]
        lo, hi = source["image_slice"]
        base, length = plan["memory_map"][part]
        assert lo <= image_offset and image_offset + PAGE <= hi and length == hi - lo
        offset = image_offset - lo
        (extent,) = [
            e
            for e in source["extents"]
            if e["offset"] <= offset and offset + PAGE <= e["offset"] + e["length"]
        ]
        result[part] = dict(
            va=page,
            pa=base + offset,
            file_offset=extent["file_offset"] + offset - extent["offset"],
            part_base=base,
            image_slice=[lo, hi],
            extent=extent,
        )
    save(receipt, result)
    return result


def ap_input(c, mode, words, k, layout):
    """An independent 16 KiB software table set. The inherited rows and
    pmap root stay owned by their producers. Only the six system instructions
    run on this CPU, using the original high instruction addresses."""
    cells = memory(c["blocks"])
    physical = c["shared_global_inputs"]["values"]
    root_va, root = struct.unpack("<QQ", cpu.read(cells, B + 0xAB81820, 16))
    assert root == physical["root_pa"] and root_va not in cells and root % PAGE == 0
    code_pa = layout["BootKC-rx"]["pa"]
    static_pa = layout["BootKC-rw"]["pa"]
    assert all(
        physical["physical_start"] <= a and a + PAGE <= physical["physical_end"] and a % PAGE == 0
        for a in (root, root + 3 * PAGE, code_pa, static_pa)
    )
    l2, code_l3, data_l3 = (root + i * PAGE for i in (1, 2, 3))
    pages = {p: bytearray(PAGE) for p in (root, l2, code_l3, code_pa)}
    if mode != "unknown":
        pages[data_l3] = bytearray(PAGE)

    def descriptor(page, index, value):
        struct.pack_into("<Q", pages[page], index * 8, value)

    assert ENTRY >> 36 == DATA >> 36 and ENTRY >> 25 != DATA >> 25
    descriptor(root, (ENTRY >> 36) & 63, l2 | 3)
    descriptor(l2, (ENTRY >> 25) & 2047, code_l3 | 3)
    descriptor(l2, (DATA >> 25) & 2047, data_l3 | 3)
    descriptor(code_l3, (ENTRY >> 14) & 2047, code_pa | 0x703)
    for pc in range(ENTRY, ENTRY + 24, 4):
        offset = layout["BootKC-rx"]["file_offset"] + pc % PAGE
        assert k.raw[offset : offset + 4] == words[pc]
        pages[code_pa][pc % PAGE : pc % PAGE + 4] = words[pc]
    if mode == "mapped":
        descriptor(data_l3, (DATA >> 14) & 2047, static_pa | 0x703)
        raw, proof = section(k, DATA + 0x810, 16)
        offset = layout["BootKC-rw"]["file_offset"] + (DATA + 0x810) % PAGE
        assert raw == k.raw[offset : offset + 16] and proof["section"] == "__percpu"
        assert all(a not in cells for a in range(DATA + 0x810, DATA + 0x820))
        c["blocks"].append(dict(address=DATA + 0x810, data=raw.hex()))
        c["percpu_storage"] = proof
    tcr = (
        24
        | (1 << 7)
        | (2 << 14)
        | (22 << 16)
        | (1 << 24)
        | (1 << 26)
        | (3 << 28)
        | (1 << 30)
        | (2 << 32)
    )
    bank = dict(
        scr_el3=0x501,
        hcr_el2=0x80000000,
        tcr_el1=tcr,
        ttbr0_el1=0,
        ttbr1_el1=root,
        mair_el1=0xFF,
        sctlr_el1=0x30D01805,
    )
    # Use the early all-masked convention on mapped inputs and a distinct
    # IRQ/FIQ control on the fault path to make the restoration observable.
    c["ap"] = dict(
        mode=mode,
        pstate=0x3C5 if mode == "mapped" else 0x305,
        registers=bank,
        pages=[dict(address=a, data=data.hex()) for a, data in pages.items()],
        planned_data_table=data_l3,
        software_data_pa=static_pa if mode == "mapped" else None,
        source="software AP TTBR1 at the published kernel_pmap root; two loader-backed KC pages, explicit child tables and DAIF",
        native_mapping=False,
    )


def event(pc, word, daif, par, *, known=True):
    return dict(pc=pc, word=word, daif=daif, par=par, known=known)


def original(c, w, d):
    ap = c["ap"]
    # Run the six KC words on a real Unicorn CPU translation regime. The
    # outer interpreter retains the rest of the active pmap register file.
    core = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    core.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    core.ctl_set_tlb_mode(uc.UC_TLB_CPU)
    installed = {block["address"] for block in ap["pages"]}
    for block in ap["pages"]:
        core.mem_map(block["address"], PAGE)
        core.mem_write(block["address"], bytes.fromhex(block["data"]))
    for name, value in ap["registers"].items():
        core.cpr_write(*ENCODINGS[name], value)
    core.reg_write(A.UC_ARM64_REG_PSTATE, ap["pstate"])
    par = None

    def step(machine, pc, op, word, events):
        nonlocal par
        assert ENTRY <= pc <= ENTRY + 20 and w[pc] == struct.pack("<I", word)
        before = core.reg_read(A.UC_ARM64_REG_PSTATE) & 0x3C0
        if pc == AT and ap["planned_data_table"] not in installed:
            events.append(event(pc, word, before, par, known=False))
            return False
        for reg in GPRS:
            core.reg_write(reg, machine.reg_read(reg))
        core.emu_start(pc, 0, count=1)
        assert core.reg_read(A.UC_ARM64_REG_PC) == pc + 4
        for reg in GPRS:
            machine.reg_write(reg, core.reg_read(reg))
        if pc == AT:
            par = core.cpr_read(*PAR)
        events.append(event(pc, word, core.reg_read(A.UC_ARM64_REG_PSTATE) & 0x3C0, par))
        return True

    result = group.original(c, w, d, system=step)
    result["ap_final"] = dict(daif=core.reg_read(A.UC_ARM64_REG_PSTATE) & 0x3C0, par=par)
    return result


class TranslationBank:
    """Independent descriptor reads for the C bus, with precise missing-input behavior."""

    def __init__(self, ap):
        self.pages = {b["address"]: bytes.fromhex(b["data"]) for b in ap["pages"]}
        self.inputs = dict(ap["registers"])
        self.inputs["mmu_at_profile"] = mmu_at.ClassicEL1NS(
            source="Unicorn ARM64_MAX classic high-VA AP control",
            ns_unknown_bit=1,
            success_impl_bit10=0,
            fault_impl_high16=0,
            regime=mmu_at.HIGH_REGIME,
        )
        self.daif = ap["pstate"] & 0x3C0
        self.par = None
        self.walks = []

    def physical(self, address, size):
        data = self.pages[address & -PAGE]
        value = data[address % PAGE : address % PAGE + size]
        self.walks[-1]["descriptors"].append([address, int.from_bytes(value, "little")])
        return value

    def action(self, machine, c, words, events, kind, pc, operand, output):
        if kind in (17, 18):
            assert pc in (B + 0x8726990, B + 0x8726C88)
            e = pte.pac(machine, c, kind, pc, operand, output[0], words)
            output[0] = e["value"]
            events.append(e)
            return 1
        word = int.from_bytes(words[pc], "little")
        assert pc == ENTRY + 4 * (9, 23, 24, 25, 26, 27).index(kind)
        if kind not in (24, 27):
            assert operand == word
        if kind == 9:
            output[0] = self.daif
        elif kind == 23:
            self.daif |= 0xC0
        elif kind == 24:
            self.walks.append(dict(va=operand, descriptors=[]))
            try:
                self.par = mmu_at.translate_ttbr1_s1e1r(self, self, operand)
            except mmu_at.MissingInput as exc:
                self.walks[-1]["missing"] = str(exc)
                events.append(event(pc, word, self.daif, self.par, known=False))
                return 0
            self.walks[-1]["par"] = self.par
        elif kind == 26:
            assert self.par is not None
            output[0] = self.par
        elif kind == 27:
            self.daif = operand & 0x3C0
        events.append(event(pc, word, self.daif, self.par))
        return 1


def check(parent, out, mode, w, k, target, version, layout):
    co = out / version
    co.mkdir(exist_ok=True)
    cp = co / (NAME + "-C.json.gz")
    if not cp.exists():
        c = resume(parent, True)
        ap_input(c, mode, w, k, layout)
        compressed(co / "own-input.json.gz", c)
        bank = TranslationBank(c["ap"])
        own = phys.reference(phys.build_library(co), c, w, system_action=bank.action)
        own.update(ap_final=dict(daif=bank.daif, par=bank.par), walks=bank.walks)
        compressed(cp, own)
    c = load(co / "own-input.json.gz")
    own = load(cp)
    row = phys.compare_state(c, target, own, co / "difference.json")
    assert target["ap_final"] == own["ap_final"]
    walks = own["walks"]
    assert walks[0]["va"] == DATA + 0x10
    initial = c["ap"]["pstate"] & 0x3C0
    final = own["ap_final"]
    assert own["result"]["translation_returns"] == (2 if mode == "mapped" else 0)
    if mode == "unknown":
        assert target["strict"] == [[3, AT, 0xD5087800, 0]] and "missing" in walks[0]
        assert final == dict(daif=initial | 0xC0, par=None)
    elif mode == "invalid":
        assert target["strict"] == [[1, B + 0x8726B20, 0x12A, 1]]
        assert final == dict(daif=initial, par=0x80F)
        assert walks[0]["descriptors"][-1][1] == 0
    else:
        assert target["strict"] == [[1, TOPOLOGY, B + 0x7A64CFC, 4]]
        assert final["daif"] == initial
        assert [walk["va"] for walk in walks] == [DATA + 0x10, DATA + 0x610]
        assert all(len(item["descriptors"]) == 3 and not item["par"] & 1 for item in walks)
        assert walks[0]["descriptors"] == walks[1]["descriptors"]
        values = struct.unpack("<QQ", cpu.read(memory(own["blocks"]), DATA + 0x810, 16))
        expected = layout["BootKC-rw"]["pa"] + DATA % PAGE
        assert values == (expected + 0x10, expected + 0x610)
        assert [e["value"] for e in own["architecture_events"] if e.get("kind") == 18] == [
            B + 0x814ECFC,
            B + 0x814ED1C,
        ]
        row.update(ops_pa=hex(values[0]), templates_pa=hex(values[1]))
    row.update(
        mode=mode,
        stop=hex(target["stop"]),
        strict=target["strict"],
        initial_daif=initial,
        final=final,
        walks=walks,
        architecture_events=len(own["architecture_events"]),
        software_tables=True,
        native_boot_admission=False,
    )
    save(co / "checks.json", row)
    print(mode, row["status"], row["ordered_accesses"], row["architecture_events"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--q", type=Path, default=Path("../.."))
    parser.add_argument(
        "--kernel",
        type=Path,
        default=Path(
            "../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
        ),
    )
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-name", default="C-v1")
    args = parser.parse_args()
    k = KC(args.kernel)
    for folder in PARENTS:
        parent = args.q / folder / "zero/thread"
        (parent / "ap").mkdir(exist_ok=True)
        layout = placement(args.q, parent / "ap")
        source = load(parent / "source.json")
        w = {pc: k.word(pc)[0] for pc, *_ in source["words"]}
        d = {pc: (mnemonic, ops) for pc, raw, mnemonic, ops in source["words"]}
        assert all(w[pc].hex() == raw for pc, raw, *_ in source["words"])
        modes = ("unknown", "invalid", "mapped") if folder == PARENTS[0] else ("mapped",)
        for mode in modes:
            out = parent / "ap" / mode
            out.mkdir(parents=True, exist_ok=True)
            tp = out / (NAME + "-target.json.gz")
            if not tp.exists():
                tc = resume(parent, False)
                ap_input(tc, mode, w, k, layout)
                compressed(out / "input.json.gz", tc)
                compressed(tp, original(tc, w, d))
            target = load(tp)
            print(
                folder,
                mode,
                target["instructions"],
                hex(target["stop"]),
                target["strict"],
                target["ap_final"],
            )
            if not args.targets_only:
                check(parent, out, mode, w, k, target, args.reference_name, layout)


if __name__ == "__main__":
    main()
