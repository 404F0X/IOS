"""Resume arm_init's stack and CpuDataEntries publications from the saved CPU number."""

from __future__ import annotations

import argparse
import ctypes as C
import struct
from pathlib import Path

import arm_vm_sptm_composed_check as boot
import pmap_bootstrap_defaults_check as defaults
import pmap_bootstrap_at_check as ap
import pmap_bootstrap_topology_check as topology
from pmap_bootstrap_at_check import (
    B,
    KC,
    cpu,
    phys,
    group,
    load,
    save,
    compressed,
    memory,
    section,
    pte,
)
from early_map_inventory_check import replay_read_proof

SELECT = B + 0x814F984
BEGIN, END = B + 0x814F9A4, B + 0x814F9FC
MASTER = B + 0x7A78DB8
SLOT = B + 0xAB82168
BOOT_VA = boot.handoff.BOOT + 8
COPY_VA = boot.handoff.BOOT_COPY + 8
GLOBAL_VA = B + 0x7A64CA0
VIRT_FIELDS = (BOOT_VA, COPY_VA, GLOBAL_VA)
MASK = (1 << 64) - 1


def placement(k, parent):
    rw = load(parent / "ap/placement.json")["BootKC-rw"]
    data, proof = section(k, cpu.CPU, 0x430)
    assert not proof["zero_fill"] and proof["section"] == "__percpu"
    file_offset = int(proof["file_offset"], 16)
    extent = rw["extent"]
    assert extent["file_offset"] <= file_offset
    assert file_offset + len(data) <= extent["file_offset"] + extent["length"]
    physical = rw["part_base"] + extent["offset"] + file_offset - extent["file_offset"]
    return dict(
        cpu_pa=physical,
        proof=proof,
        file_offset=file_offset,
        method="BootKC-rw linear extent, software placement control",
        native_boot_admission=False,
    )


def linear_anchor(q, parent, out, layout):
    # Use the earlier translations on the preceding page. The CPU object's
    # distinct file extent offset is held out of the base calculation.
    mapped = parent / "ap/mapped"
    writer = q / "sptm-main-bootargs/full-source"
    plan = load(q / "sptm-loader-plan/large-prefix.json")
    original = load(writer / "source-writer-original.json")
    assert original["source"]["commit"] == plan["source_commit"]
    own = load(writer / "C-full-v1/source-writer-C.json")
    assert original["writes"] == own["writes"]
    wire = bytes.fromhex(original["writes"][0]["data"])
    source_va, base_pa = struct.unpack_from("<QQ", wire, 8)
    anchors = []
    for path in (mapped / (ap.NAME + "-target.json.gz"), mapped / "C-v1" / (ap.NAME + "-C.json.gz")):
        writes = {
            a: int.from_bytes(bytes.fromhex(data), "little")
            for mode, pc, a, n, data, *_ in load(path)["accesses"]
            if mode == "w" and pc in (B + 0x814ED04, B + 0x814ED24)
        }
        for offset, slot in ((0x10, 0x810), (0x610, 0x818)):
            va = ap.DATA + offset
            pa = writes[ap.DATA + slot]
            anchors.append(dict(actor=path.name, va=va, pa=pa, virt_base=va - (pa - base_pa)))
    virt_base = anchors[0]["virt_base"]
    assert all(a["virt_base"] == virt_base for a in anchors)
    assert cpu.CPU // ap.PAGE == ap.DATA // ap.PAGE + 1
    predicted = base_pa + cpu.CPU - virt_base
    assert predicted == layout["cpu_pa"]
    offsets = {}
    for part in ("BootKC-ro", "BootKC-rx", "BootKC-rw"):
        image_start = plan["images"]["BootKC"]["vmin"] + plan["parts"][part]["image_slice"][0]
        offsets[part] = source_va + plan["memory_map"][part][0] - base_pa - image_start
    assert offsets["BootKC-rw"] == source_va - virt_base
    report = dict(
        anchors=anchors,
        file_extent=layout,
        phys_base=base_pa,
        virt_base=virt_base,
        predicted_cpu_pa=predicted,
        writer_virt_base=source_va,
        source_commit=plan["source_commit"],
        linear_offsets=offsets,
        uniform_linear_offset=len(set(offsets.values())) == 1,
        native_boot_admission=False,
    )
    save(out / "placement-check.json", report)
    print(
        "prior translations",
        hex(virt_base),
        "next page",
        hex(predicted),
        "writer",
        hex(source_va),
        "linear offsets",
        {k: hex(v) for k, v in offsets.items()},
    )
    return report


def prefix_reference(base, dest, raw, stages, manifest):
    old = load(base / "prefix/C-v1/to-offsets-C.json.gz")
    assert not old["architecture_events"]
    co = dest / "C-v1"
    co.mkdir(exist_ok=True)
    path = co / "to-offsets-C.json.gz"
    if path.exists():
        return load(path)
    lib = defaults.virtual.build(co)
    current = dict(blocks=raw["blocks"])
    offset = 0
    events = []
    results = []
    for (arg, t), info, prior in zip(stages, manifest, old["stage_results"], strict=True):
        n = prior["reads"] + prior["writes"]
        rows = old["accesses"][offset : offset + n]
        offset += n
        if info["reused"]:
            replay_read_proof(current, rows)
            results.append(prior)
        else:
            assert info["symbol"] == "arm_vm_handoff", info
            new = boot.prot.protection_reference(
                lib,
                dict(arg, blocks=current["blocks"]),
                "vm_arm_vm_handoff_reference",
                boot.handoff.Result,
            )
            assert (new["status"], new["stop"], new["strict"]) == (t["status"], t["stop"], t["strict"])
            assert not new["architecture_events"] and new["result"] == prior
            current["blocks"] = new["blocks"]
            rows = new["accesses"]
            results.append(new["result"])
        events.extend(rows)
    assert offset == len(old["accesses"])
    result = dict(old, blocks=current["blocks"], accesses=events, stage_results=results)
    compressed(path, result)
    return result


def linear_prefix(k, q, base, out, layout, anchor):
    prefix = out / "prefix"
    prefix.mkdir(parents=True, exist_ok=True)
    raw = load(base / "raw-input.json.gz")
    phys_base = int.from_bytes(cpu.read(memory(raw["blocks"]), BOOT_VA + 8, 8), "little")
    assert phys_base == anchor["phys_base"]
    virt_base = anchor["virt_base"]
    boot.put(raw, BOOT_VA, virt_base, 8)
    raw["cpu_placement"] = dict(layout, virt_base=virt_base, phys_base=phys_base)
    path = out / "raw-input.json.gz"
    if path.exists():
        assert load(path) == raw
    else:
        compressed(path, raw)
    a = argparse.Namespace(q=q, output=prefix, pmap_shared=True, reuse_from=base / "prefix")
    manifest, stages = boot.targets(k, a, raw, through_offsets=True)
    changed = [s["name"] for s in manifest if not s["reused"]]
    print("linear BootArgs", hex(virt_base), "changed", changed)
    assert changed == ["args-copy", "physical-prefix"]
    ref = prefix_reference(base, prefix, raw, stages, manifest)
    summary = boot.compare_prefix(raw, manifest, stages, ref, prefix / "C-v1", pmap_entry=False)
    assert stages[-1][1]["frame"] == load(base / "prefix/vm-offsets-target.json.gz")["frame"]
    for own, blocks, old_path in [
        (False, stages[-1][1]["blocks"], "vm-offsets-target.json.gz"),
        (True, ref["blocks"], "C-v1/to-offsets-C.json.gz"),
    ]:
        old = memory(load(base / "prefix" / old_path)["blocks"])
        cells = memory(blocks)
        assert cells.keys() == old.keys()
        for address in VIRT_FIELDS:
            assert cpu.read(cells, address, 8) == struct.pack("<Q", virt_base)
            old.update(enumerate(struct.pack("<Q", virt_base), address))
        assert old == cells, (
            "extra prefix difference",
            own,
            [hex(a) for a in old if old[a] != cells[a]][:8],
        )
    save(prefix / "C-v1/checks.json", dict(summary, changed=changed, placement=raw["cpu_placement"]))
    print("prefix", summary["status"], summary["new_original_words"])
    return stages[-1][1]["blocks"], ref["blocks"]


def bind(k, out, *, include_selection=False):
    words = {}
    decoded = {}
    cs = pte.data.Cs(pte.data.CS_ARCH_ARM64, pte.data.CS_MODE_ARM)
    start = SELECT if include_selection else BEGIN
    for pc in range(start, END, 4):
        words[pc] = k.word(pc)[0]
        op = next(cs.disasm(words[pc], pc))
        decoded[pc] = (op.mnemonic, op.op_str)
    storage, proof = section(k, SLOT, 16 * (10 if include_selection else 1))
    assert proof["zero_fill"] and proof["section"] == "__common"
    save(
        out / "source.json",
        dict(
            build="21G93",
            entry=start,
            stop=END,
            public_source="osfmk/arm64/sptm/arm_init_sptm.c:691..701",
            slot=proof,
            words=[[pc, raw.hex(), *decoded[pc]] for pc, raw in words.items()],
        ),
    )
    return words, decoded, storage


def downstream(q, base, parent, own):
    stages = [
        (q / "pmap-bootstrap-frame", "software-active-entry-frame-producer", "C-v2"),
        (q / "pmap-bootstrap-lock-group", group.NAME, "C-v2"),
        (q / "pmap-bootstrap-kernel", defaults.active.kernel.NAME, "C-v2"),
        (base, defaults.NAME, "C-v1"),
        (parent.parents[1], phys.NAME, "C-v2"),
        (parent.parent, cpu.zero.NAME, "C-v1"),
    ]
    for folder, name, version in stages:
        path = folder / version / (name + "-C.json.gz") if own else folder / (name + "-target.json.gz")
        yield name, load(path)["accesses"]


def carry_bootargs(q, base, parent, own, prefix, cells):
    # The prefix changed exactly these three words. Between the prefix and
    # the saved thread boundary, no load, store or private spill may touch them.
    changed = {a + j for a in VIRT_FIELDS for j in range(8)}
    proof = {}
    for name, rows in downstream(q, base, parent, own):
        for _, pc, a, n, *_ in rows:
            if any(a < start + 8 and start < a + n for start in VIRT_FIELDS):
                raise ValueError(("changed word consumed before arm_init", name, hex(pc), hex(a)))
        proof[name] = len(rows)
    fresh = memory(prefix)
    old = load(
        base / ("prefix/C-v1/to-offsets-C.json.gz" if own else "prefix/vm-offsets-target.json.gz")
    )
    original = memory(old["blocks"])
    for address in changed:
        assert cells[address] == original[address]
        cells[address] = fresh[address]
    return proof


def inputs(q, base, parent, own, storage, prefix):
    declarations = load(parent / "cold-windows.json")["declarations"]
    prior = cpu.resume(parent.parent, declarations, own)
    phases = load(parent / "publisher-target.json.gz")
    if own:
        rows = load(parent / "publisher-public-C.json.gz")
        end = next(i for i, r in enumerate(rows) if r[1] == BEGIN - 4) + 1
        replay_read_proof(prior, rows[:end])
    else:
        replay_read_proof(prior, phases[0]["accesses"] + phases[1]["accesses"])
    cells = memory(prior["blocks"])
    proof = carry_bootargs(q, base, parent, own, prefix, cells) if prefix is not None else {}
    master = int.from_bytes(cpu.read(cells, B + 0x7A78DB8, 4), "little")
    assert master == int.from_bytes(cpu.read(cells, cpu.CPU, 2), "little") == 0
    assert all(a not in cells for a in range(SLOT, SLOT + 16))
    cells.update(enumerate(storage, SLOT))
    # Compare only the state consumed by this fragment. The full outer CPU
    # and its stack belong to pmap and stay suspended on their own Bus.
    if own:
        x = [0] * 31
        x[8], x[23] = master, cpu.CPU
        mask = (1 << 8) | (1 << 23)
        origins = [0 if mask >> i & 1 else i + 1 for i in range(31)]
        sp = 0x7E7F00
        qdata = "a5" * 512
        nzcv = 0
    else:
        f = phases[1]["frame"]
        assert f["pc"] == BEGIN and f["x"][23] == cpu.CPU and f["x"][8] == master
        x, sp, qdata, nzcv = f["x"], f["sp"], f["q"], f["nzcv"] << 28
        mask = (1 << 31) - 1
        origins = [0] * 31
    areas = [(cpu.CPU, 0x430), (COPY_VA, 16), (SLOT, 16)]
    c = dict(
        entry=BEGIN,
        stop_pc=END,
        registers=x,
        sp=sp,
        initial_q=qdata,
        initial_nzcv=nzcv,
        known_mask=mask,
        nzcv_known=False,
        q_known=False,
        q_known_mask=0,
        origin=origins,
        pauth=prior["pauth"],
        architecture={},
        private_ranges=[],
        unknown_memory=[],
        retained_verified_bytes=[],
        blocks=[dict(address=a, data=cpu.read(cells, a, n).hex()) for a, n in areas],
        intervening_untouched=proof,
        native_boot_admission=False,
    )
    return c, cells


def stack_action(machine, c, pc, word, pointer, modifier, events):
    assert pc == B + 0x814F9C4 and word == 0xDAC10A30
    event = dict(pc=pc, word=word, operand=pointer, modifier=modifier, known="stack_profile" in c)
    events.append(event)
    if not event["known"]:
        return None
    assert c["stack_profile"] == "software-APDA-zero-EnDA"
    core = machine._pac_cpu
    ar = pte.ar
    core.cpr_write(3, 0, 1, 0, 0, c["pauth"]["sctlr_el1"] | (1 << 27))
    core.cpr_write(3, 0, 2, 2, 0, 0)
    core.cpr_write(3, 0, 2, 2, 1, 0)
    core.mem_write(0x200000, struct.pack("<I", word))
    core.reg_write(ar.UC_ARM64_REG_X16, pointer)
    core.reg_write(ar.UC_ARM64_REG_X17, modifier)
    core.emu_start(0x200000, 0, count=1)
    event["value"] = core.reg_read(ar.UC_ARM64_REG_X16)
    return event["value"]


def original(c, words, decoded):
    def step(machine, pc, op, word, events):
        assert op == "pacda"
        reg = pte.ar.UC_ARM64_REG_X16
        value = stack_action(
            machine,
            c,
            pc,
            word,
            machine.reg_read(reg),
            machine.reg_read(pte.ar.UC_ARM64_REG_X17),
            events,
        )
        if value is None:
            return False
        machine.reg_write(reg, value)
        return True

    return group.original(c, words, decoded, system=step)


def action(machine, c, words, events, kind, pc, operand, output):
    assert kind == 28
    value = stack_action(
        machine, c, pc, int.from_bytes(words[pc], "little"), operand, output[0], events
    )
    if value is None:
        return 0
    output[0] = value
    return 1


def compare(out, t_input, c_input, words, decoded, lib, layout):
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    tp = out / "stacks-target.json.gz"
    if not tp.exists():
        compressed(out / "input.json.gz", t_input)
        compressed(tp, original(t_input, words, decoded))
    target = load(tp)
    cp = co / "stacks-C.json.gz"
    if not cp.exists():
        compressed(co / "own-input.json.gz", c_input)
        compressed(cp, phys.reference(lib, c_input, words, system_action=action))
    own = load(cp)
    assert load(out / "input.json.gz") == t_input and load(co / "own-input.json.gz") == c_input
    report = phys.compare_state(c_input, target, own, co / "difference.json")
    report.update(stop=hex(target["stop"]), native_boot_admission=False)
    if "stack_profile" not in t_input:
        assert target["strict"] == [[3, B + 0x814F9C4, 0xDAC10A30, 0]]
        assert len(target["accesses"]) == (5 if t_input["entry"] == SELECT else 1)
    else:
        assert target["stop"] == END and target["instructions"] == (END - t_input["entry"]) // 4
        cells = memory(own["blocks"])
        signed, interrupt, exception = struct.unpack("<QQQ", cpu.read(cells, cpu.CPU + 0x10, 24))
        assert interrupt == B + 0xAC04000 and exception == B + 0xAC0C000
        assert signed != interrupt and signed == own["architecture_events"][0]["value"]
        va, pa = struct.unpack("<QQ", cpu.read(cells, COPY_VA, 16))
        logical = (
            int.from_bytes(cpu.read(cells, cpu.CPU, 2), "little")
            if t_input["entry"] == SELECT
            else c_input["registers"][8]
        )
        slot = SLOT + 16 * logical
        entry_pa, entry_va = struct.unpack("<QQ", cpu.read(cells, slot, 16))
        if t_input["entry"] == SELECT:
            assert logical == int.from_bytes(cpu.read(cells, MASTER, 4), "little")
            assert own["state"]["cpu"]["x"][8] == slot
            before = memory(c_input["blocks"])
            for i in range(10):
                address = SLOT + 16 * i
                if address != slot:
                    assert cpu.read(cells, address, 16) == cpu.read(before, address, 16)
            report.update(master_cpu=logical, slot=hex(slot))
        assert entry_va == cpu.CPU and entry_pa == (pa + cpu.CPU - va) & MASK
        fits = pa <= entry_pa and entry_pa + 0x430 <= pa + 0x20000000
        assert fits == bool(t_input["intervening_untouched"])
        if fits:
            assert entry_pa == layout["cpu_pa"]
        report.update(
            cpu_pa=hex(entry_pa),
            cpu_va=hex(entry_va),
            in_software_ram=fits,
            matches_loader=entry_pa == layout["cpu_pa"],
            interrupt=hex(interrupt),
            exception=hex(exception),
            stack_profile=t_input["stack_profile"],
        )
    save(co / "checks.json", report)
    print(
        out.name, report["status"], report["new_original_words"], report["stop"], report.get("cpu_pa")
    )
    return target, own


def apply_effects(cells, rows):
    for mode, pc, addr, n, raw, *_ in rows:
        data = bytes.fromhex(raw)
        assert len(data) == n
        before = cpu.read(cells, addr, n)
        if mode == "r":
            assert before == data, (hex(pc), hex(addr), "changed replay read")
        else:
            assert mode == "w"
            cells.update(enumerate(data, addr))


def bind_thread(k, source):
    words = {}
    decoded = {}
    for f in source["functions"]:
        if f["name"] not in ("copy_publish_boot_thread", "machine_set_current_thread", "memcpy"):
            continue
        for address, raw, op, args in f["words"]:
            pc = int(address, 16)
            words[pc] = k.word(pc)[0]
            assert words[pc].hex() == raw
            decoded[pc] = (op, args)
    return words, decoded


def thread_suffix(k, parent, out, actors, results, lib):
    (tc, tm), (_, cm) = actors
    for (_, cells), result in zip(actors, results, strict=True):
        apply_effects(cells, result["accesses"])
        assert all(cells[a] == v for a, v in memory(result["blocks"]).items())
    # The inserted window changed X8..X10 and X16..X17. Resume from its
    # complete original frame instead of reusing the old thread entry.
    stage = out / "publisher-target.json.gz"
    if not stage.exists():
        words, decoded = bind_thread(k, load(parent / "cold-windows.json"))
        f = results[0]["frame"]
        helper = dict(
            tc,
            entry=f["pc"],
            registers=f["x"],
            sp=f["sp"],
            initial_q=f["q"],
            initial_nzcv=f["nzcv"] << 28,
            stop_pc=B + 0x814FA50,
            blocks=cpu.blocks(tm),
        )
        assert all(a not in tm for a in range(f["sp"] - 16, f["sp"]))
        helper["blocks"].append(dict(address=f["sp"] - 16, data="cc" * 16))
        target = group.original(helper, words, decoded, system=cpu.system({}))
        compressed(stage, target)
    t = load(stage)
    assert t["initial_frame"] == results[0]["frame"]
    assert t["status"] == 0 and t["stop"] == B + 0x814FA50 and t["frame"]["sp"] == tc["sp"]
    trace = load(parent / "publisher-public-C.json.gz")
    start = next(i for i, r in enumerate(trace) if r[1] == BEGIN - 4) + 1
    rows = trace[start:]
    assert [a for a in t["accesses"] if a[2] >= B] == rows
    apply_effects(tm, rows)
    actual = memory(t["blocks"])
    assert len(actual) == len(tm) + 16 and all(actual[a] == v for a, v in tm.items())
    # Reuse the public C bus order, with an independent readable producer
    # for the thread bytes and the three register publications.
    thread = (C.c_ubyte * 0x578)()
    lib.ap_boot_thread.argtypes = [C.c_void_p, phys.U, C.c_void_p]
    lib.ap_boot_thread.restype = None
    lib.ap_boot_thread(cpu.read(cm, cpu.TEMPLATE, 0x578), cpu.CPU, thread)
    apply_effects(cm, rows)
    assert cpu.read(cm, cpu.THREAD, 0x578) == bytes(thread)
    bank = dict(
        tpidr_el1=cpu.THREAD,
        tpidr_el0=int.from_bytes(cpu.read(cm, cpu.CPU + 0x428, 8), "little"),
        tpidrro_el0=int.from_bytes(thread[0x130:0x138], "little"),
    )
    assert bank == {e["register"]: e["value"] for e in t["architecture_events"] if e["kind"] == "msr"}
    return bank, dict(original_words=t["instructions"], ordered_public_accesses=len(rows))


def continue_active(parent, out, own, cells, bank, layout):
    mapped = parent / "ap/mapped"
    order = [
        (parent, cpu.NAME, "C-v2"),
        (mapped, ap.NAME, "C-v1"),
        (mapped / "cpu-id", topology.NAME, "C-v1"),
    ]
    # Compare each actor to its own saved parent. Only the three virtual
    # base words, the three stack fields and the new CPU slot may differ.
    delta = {a + j for a in VIRT_FIELDS for j in range(8)}
    delta.update(range(cpu.CPU + 0x10, cpu.CPU + 0x28))
    extra = set(range(SLOT, SLOT + 16))
    preserved = {a: cells[a] for a in delta | extra}
    counts = {}
    for i, (folder, name, version) in enumerate(order):
        src = folder / version if own else folder
        c = load(src / ("own-input.json.gz" if own else "input.json.gz"))
        assert bank == c["architecture"]
        baseline = memory(c["blocks"])
        if i:
            addr, n = (ap.DATA + 0x810, 16) if i == 1 else (topology.ROWS + 4, 4)
            additions = set(range(addr, addr + n))
            assert baseline.keys() - cells.keys() == additions
            cells.update({a: baseline[a] for a in additions})
        assert cells.keys() - baseline.keys() == extra and baseline.keys() <= cells.keys()
        assert all(a in delta or cells[a] == v for a, v in baseline.items())
        initial = cpu.blocks(cells)
        result = load(src / (name + ("-C.json.gz" if own else "-target.json.gz")))
        apply_effects(cells, result["accesses"])
        counts[name] = len(result["accesses"])
        assert all(cells[a] == v for a, v in preserved.items())
    final = memory(result["blocks"])
    assert cells.keys() == final.keys() | extra and all(
        a in delta or cells[a] == v for a, v in final.items()
    )
    assert int.from_bytes(cpu.read(cells, SLOT, 8), "little") == layout["cpu_pa"]
    assert (result["result"]["stop"] if own else result["stop"]) == topology.NEXT
    actor_out = out / "C-v1" if own else out
    c.update(
        blocks=initial,
        stack_profile="software-APDA-zero-EnDA",
        cpu_placement=layout,
        replayed_counts=counts,
        software_linear_layout=True,
    )
    result.update(blocks=cpu.blocks(cells), replayed_counts=counts)
    compressed(actor_out / ("own-input.json.gz" if own else "input.json.gz"), c)
    compressed(actor_out / (topology.NAME + ("-C.json.gz" if own else "-target.json.gz")), result)
    return c, result


def integrate(k, parent, out, actors, results, lib, layout):
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    bank, thread = thread_suffix(k, parent, out, actors, results, lib)
    tc, t = continue_active(parent, out, False, actors[0][1], bank, layout)
    cc, g = continue_active(parent, out, True, actors[1][1], bank, layout)
    assert tc["ap_final"] == cc["ap_final"]
    row = phys.compare_state(cc, t, g, co / "difference.json")
    row.update(
        thread=thread,
        stop=hex(topology.NEXT),
        cpu_pa=hex(layout["cpu_pa"]),
        original_replay=t["replayed_counts"],
        C_replay=g["replayed_counts"],
        native_boot_admission=False,
        percpu_returned=False,
    )
    row["replayed_final_words"] = row.pop("new_original_words")
    save(co / "checks.json", row)
    print("active", row["status"], thread, row["stop"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--q", type=Path, default=Path("../.."))
    p.add_argument(
        "--kernel",
        type=Path,
        default=Path(
            "../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"
        ),
    )
    args = p.parse_args()
    k = KC(args.kernel)
    base = args.q / "pmap-bootstrap-defaults"
    parent = base / "phystokv/zero/thread"
    out = parent / "cpu-entries"
    out.mkdir(exist_ok=True)
    layout = placement(k, parent)
    anchor = linear_anchor(args.q, parent, out, layout)
    path = out / "linear/prefix"
    if (path / "C-v1/checks.json").exists():
        prior = load(path / "C-v1/checks.json")["placement"]
        assert prior == dict(layout, virt_base=anchor["virt_base"], phys_base=anchor["phys_base"])
        if (out / "linear/active/C-v1/checks.json").exists():
            print("saved active", load(out / "linear/active/C-v1/checks.json")["stop"])
            return
        prefix = (
            load(path / "vm-offsets-target.json.gz")["blocks"],
            load(path / "C-v1/to-offsets-C.json.gz")["blocks"],
        )
    else:
        prefix = linear_prefix(k, args.q, base, out / "linear", layout, anchor)
    words, decoded, storage = bind(k, out)
    lib = phys.build_library(out, extra_sources=[phys.HERE.parent / "ane_sender/typed_cold.c"])
    for mode in ("inherited", "linear"):
        if mode == "inherited" and (out / mode / "C-v1/checks.json").exists():
            continue
        actors = [
            inputs(args.q, base, parent, own, storage, prefix[int(own)] if mode == "linear" else None)
            for own in (False, True)
        ]
        tc, cc = [c for c, _ in actors]
        if mode == "inherited":
            compare(out / "missing-apda", tc, cc, words, decoded, lib, layout)
        tc["stack_profile"] = cc["stack_profile"] = "software-APDA-zero-EnDA"
        if mode == "linear" and (out / mode / "C-v1/checks.json").exists():
            results = (
                load(out / mode / "stacks-target.json.gz"),
                load(out / mode / "C-v1/stacks-C.json.gz"),
            )
        else:
            results = compare(out / mode, tc, cc, words, decoded, lib, layout)
        if mode == "linear":
            integrate(k, parent, out / mode / "active", actors, results, lib, layout)


if __name__ == "__main__":
    main()
