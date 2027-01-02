"""Resolve the boot CPU from the active software MPIDR and the J717AP CPU subtree."""

import argparse
import ctypes as C
from pathlib import Path
import struct
import subprocess

import sptm_entry_slot_dt_check as dt
import sptm_main_source_slot_check as slot
from research.sptm_startup_memory.device_tree import project_template
from vnode_reference_check import Action, Bus, U, compressed, load, save

prior, f, A = dt.prior, dt.f, dt.A
Q = prior.context.Q
SOURCE = prior.OUTPUT
OUTPUT = Q / "sptm-entry-slot-cpu"
MPIDR = (3, 0, 0, 0, 5)
START, MISSING, MAPPING = 0x896AC, 0x73174, 0x730A4
KEYS = ("cpu-impl-reg", "acc-impl-reg", "cpm-impl-reg")


def topology(case, template):
    spans = {}
    projected, changes, nodes = project_template(template.read_bytes(), node_spans=spans)
    lo, hi = spans["/device-tree/cpus"]
    tree = bytearray.fromhex(case["publication"]["tree_raw"])
    (children,) = struct.unpack_from("<I", tree, 4)
    struct.pack_into("<I", tree, 4, children + 1)
    tree.extend(projected[lo:hi])
    case["publication"]["tree_raw"] = tree.hex()
    case["publication"]["tree_origin"] = "analysis tree plus projected J717AP /cpus"
    cpus = []
    for path, props in nodes.items():
        if path.startswith("/device-tree/cpus/"):
            cpus.append(
                dict(
                    name=path,
                    reg=int.from_bytes(props["reg"], "little"),
                    cpu_id=int.from_bytes(props["cpu-id"], "little"),
                    ranges={key: struct.unpack("<QQ", props[key]) for key in KEYS},
                )
            )
    assert len(cpus) == 10 and cpus[0]["reg"] == case["pauth_mpidr"] & 0xFFFF
    return dict(
        source=template.name,
        start=lo,
        end=hi,
        cpus=cpus,
        length_bits_cleared=sum(lo <= e["offset"] < hi for e in changes),
        branch="explicit input at 896A8 before second DT initialization",
        native_boot_admission=False,
    )


def backing(case, saved):
    reader = f.LoaderBacking(case["plan"])
    for block in saved["overlays"]:
        reader.write(block["address"], bytes.fromhex(block["data"]))
    return reader


def branch(case, out, info, original):
    # Publish only the subtree delta. The active tree retains all preceding
    # writes including entropy consumption. The two serializers use their
    # own earlier BootArgs producer and their own accumulated RAM.
    copy = Q / "sptm-entry-slot-copy"
    if original:
        producer = load(copy / "analysis-tree-original.json")["producer"]
        saved = load(SOURCE / "target.json.gz")
        actor = "original"
    else:
        producer = load(copy / "C-v1/reference.json.gz")["prepublication"]["producer"]
        saved = load(SOURCE / "C-v1/C.json.gz")
        actor = "independent"
    reader = backing(case, saved)
    try:
        writes = []

        def receive(address, data):
            writes.append((address, data))
            reader.write(address, data)

        slot.publish_tree(reader, receive, case, actor, out, producer)
    finally:
        reader.close()
    ((address, emitted),) = writes
    old_size = load(copy / "C-v1/checks.json")["analysis_ADT_bytes"]
    assert len(emitted) == old_size + info["end"] - info["start"]
    assert (
        emitted[old_size:]
        == bytes.fromhex(case["publication"]["tree_raw"])[info["start"] - info["end"] :]
    )
    reader = backing(case, saved)
    try:
        live = reader.read(address, old_size)
        (old_count,) = struct.unpack_from("<I", live, 4)
        assert struct.unpack_from("<I", emitted, 4)[0] == old_count + 1
        after = live[:4] + emitted[4:8] + live[8:] + emitted[old_size:]
        _, changed, nodes = project_template(after)
        assert not changed and nodes["/device-tree/cpus/cpu0"]["reg"] == bytes(4)
        reader.write(address + 4, emitted[4:8])
        reader.write(address + old_size, emitted[old_size:])
        assert reader.read(address, len(after)) == after
        saved["overlays"] = reader.state()["overlays"]
        saved["tree_input"] = dict(
            actor=actor,
            address=address,
            before=old_size,
            after=len(after),
            delta_offsets=[4, old_size],
            native_boot_admission=False,
        )
    finally:
        reader.close()
    return saved


def with_cpus(root, template):
    root.mkdir(exist_ok=True)
    case = load(SOURCE / "dt/input.json.gz")
    info = topology(case, template)
    ip = root / "branch-input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    save(root / "topology.json", info)
    case["context_scope"] = info["branch"]
    inputs = root / "branch"
    (inputs / "C-v1").mkdir(parents=True, exist_ok=True)
    tp, cp = inputs / "target.json.gz", inputs / "C-v1/C.json.gz"
    if not tp.exists():
        compressed(tp, branch(case, inputs, info, True))
    if not cp.exists():
        compressed(cp, branch(case, inputs, info, False))
    assert prior.memory_runs(load(tp)["overlays"]) == prior.memory_runs(load(cp)["overlays"])
    second = root / "dt"
    second.mkdir(exist_ok=True)
    target = second / "target.json.gz"
    if not target.exists():
        compressed(target, dt.original(case, load(tp)))
    if not (second / "C-v1/checks.json").exists():
        dt.compare(case, inputs, load(target), second / "C-v1")
    return case, second


def restore(case, saved, start=START):
    domain = prior.restore(case, saved, start)
    value = case["pauth_mpidr"]
    if value is None:
        raise ValueError("missing software MPIDR_EL1")
    domain.cpu.cpr_write(*MPIDR, value)
    assert domain.cpu.cpr_read(*MPIDR) == value
    return domain


def mpidr_register(domain, base, pc):
    reg = {START: 8, 0x89E4C: 9}[pc - base]
    assert int.from_bytes(domain.main_words[pc], "little") == 0xD53800A0 | reg
    return f.rid(reg)


def original(case, saved, start=START, stops=(MISSING, MAPPING)):
    domain = restore(case, saved, start)
    cpu, base = domain.cpu, f.base(case)
    rows, paths, events = [], [], []
    prior.track_memory(domain, rows, paths)
    while (pc := cpu.reg_read(A.UC_ARM64_REG_PC)) - base not in stops:
        assert len(domain.pac_fetches) < 50000 and pc in domain.main_words, hex(pc - base)
        op, args = domain.main_decoded[pc]
        if op in ("pacibsp", "retab"):
            lr, sp = cpu.reg_read(f.rid(30)), cpu.reg_read(A.UC_ARM64_REG_SP)
        if op == "mrs":
            destination = mpidr_register(domain, base, pc)
        try:
            cpu.emu_start(pc, 0, count=1)
        except Exception as exc:
            raise RuntimeError((hex(pc - base), op, args, len(rows))) from exc
        if op in ("pacibsp", "retab"):
            kind = 17 if op == "pacibsp" else 18
            value = cpu.reg_read(f.rid(30) if kind == 17 else A.UC_ARM64_REG_PC)
            events.append(dt.event(domain, pc, kind, lr, sp, value))
        elif op == "mrs":
            value = cpu.reg_read(destination)
            assert value == case["pauth_mpidr"]
            events.append(dt.event(domain, pc, 12, 0, 0, value))
    frame = prior.cpu_frame(cpu)
    state = dt.checkpoint(domain, saved, rows, paths, events)
    state["architecture"] = dict(state["architecture"], PSTATE=cpu.reg_read(A.UC_ARM64_REG_PSTATE))
    state.update(frame=frame, stop=pc, instructions=len(domain.pac_fetches), status=0, strict=[])
    if pc == base + MISSING:
        state.update(status=4, strict=[[4, pc, base + 0x94A84, 0]])
    if pc == base + 0x89E0C:
        state.update(status=4, strict=[[4, pc, base + 0x8D558, 0]])
    domain.main_reader.close()
    return state


class Result(C.Structure):
    _fields_ = [
        (k, U) for k in "stop missing width reads writes actions cpu_id cpus node record".split()
    ] + [("status", C.c_uint)]


def build(out, *, initializer=False):
    sources = [
        prior.context.HERE / f"sptm_{name}.c"
        for name in ("entry_slot_cpu", "io_ranges", "debug_header")
    ]
    dest = out / "cpu.so"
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
            *map(str, sources),
            "-o",
            str(dest),
        ],
        check=True,
    )
    lib = C.CDLL(str(dest.resolve()))
    run = lib.vm_sptm_entry_slot_cpu_init_reference if initializer else lib.vm_sptm_entry_slot_cpu_reference
    state = prior.regions.sort.State
    result_type = C.c_void_p if initializer else C.POINTER(Result)
    run.argtypes = [C.POINTER(Bus), U, U, C.POINTER(state), result_type, C.POINTER(state)]
    return run


def reference(case, saved, run, domain, start, result):
    cpu, base = domain.cpu, f.base(case)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, result):
        try:
            modifier = result[0]
            if kind == 12:
                assert operand == 0
                destination = mpidr_register(domain, base, pc)
                cpu.emu_start(pc, 0, count=1)
                value = cpu.reg_read(destination)
                assert value == case["pauth_mpidr"]
                modifier = 0
            else:
                value = dt.pauth_step(domain, kind, pc, operand, modifier)
            events.append(dt.event(domain, pc, kind, operand, modifier, value))
            result[0] = value
            return 1
        except Exception as exc:
            errors.append([hex(pc), repr(exc)])
            return 0

    bus = prior.data_bus(domain, rows, paths, errors, action)
    state = prior.regions.sort.State
    entry = prior.regions.state_from(saved["final_state"], state)
    final = state()
    status = run(C.byref(bus), base, base + start, C.byref(entry), C.byref(result), C.byref(final))
    assert status == result.status and not errors, errors
    serial = f.main.image.vr.pl.serial
    own = dt.checkpoint(domain, saved, rows, paths, events)
    own.update(
        result=serial(result),
        final_state=serial(final),
        original_state_imported=False,
        strict=[[status, result.stop, result.missing, result.width]] if status else [],
    )
    if final.nzcv_known:
        pstate = (saved["architecture"]["PSTATE"] & 0x0FFFFFFF) | (final.nzcv << 28)
        own["architecture"] = dict(own["architecture"], PSTATE=pstate)
    domain.main_reader.close()
    return own


def compare(case, target, parent, out, version):
    co = out / version
    co.mkdir(exist_ok=True)
    cp = co / "C.json.gz"
    if not cp.exists():
        saved = load(parent / "C-v1/C.json.gz")
        compressed(cp, reference(case, saved, build(co), restore(case, saved), START, Result()))
    own = load(cp)
    summary = compare_state(target, own)
    r = own["result"]
    base = f.base(case)
    assert r["cpu_id"] == case["pauth_mpidr"] & 0xFFFF
    if out.name == "original-tree":
        assert own["strict"] == [[4, base + MISSING, base + 0x94A84, 0]]
        summary.update(status="PASS_MISSING_CPU_DIRECTORY")
    else:
        compare_ranges(case, out, own, summary)
    save(co / "checks.json", summary)
    print(summary["status"], summary["known_mask"], summary["mutable_bytes"])


def compare_state(target, own):
    r, state, frame = own["result"], own["final_state"], target["frame"]
    assert (r["status"], r["stop"], own["strict"]) == (
        target["status"],
        target["stop"],
        target["strict"],
    ), r
    for key in ("accesses", "translated_accesses", "architecture_events"):
        a, b = target[key], own[key]
        if a != b:
            index = next(
                (j for j, (left, right) in enumerate(zip(a, b)) if left != right), min(len(a), len(b))
            )
            raise AssertionError(
                (key, index, len(a), len(b), a[index : index + 1], b[index : index + 1])
            )
    for key in ("architecture", "standard_pauth_keys", "software_cpu_bank_after"):
        assert own[key] == target[key], key
    assert prior.memory_runs(own["overlays"]) == prior.memory_runs(target["overlays"])
    assert state["nzcv_known"] and frame["nzcv"] == state["nzcv"]
    assert state["sp_known"] and frame["sp"] == state["sp"]
    for i, value in enumerate(state["x"]):
        if state["known_mask"] >> i & 1:
            assert frame["x"][i] == value, (i, hex(frame["x"][i]), hex(value))
    assert r["reads"] + r["writes"] == len(own["accesses"])
    assert r["actions"] == len(own["architecture_events"])
    return dict(
        result=r,
        instructions=target["instructions"],
        accesses=len(own["accesses"]),
        architecture_events=len(own["architecture_events"]),
        known_mask=hex(state["known_mask"]),
        stop=hex(r["stop"]),
        original_state_imported=False,
        native_boot_admission=False,
        mutable_bytes=sum(len(b["data"]) // 2 for b in own["overlays"]),
    )


def compare_ranges(case, out, own, summary):
    r, state = own["result"], own["final_state"]
    base = f.base(case)
    assert not r["status"] and r["stop"] == base + MAPPING and r["record"] == base + 0x9C030
    info = load(out / "topology.json")
    (cpu,) = [row for row in info["cpus"] if row["reg"] == r["cpu_id"]]
    ranges = [cpu["ranges"][key] for key in KEYS]
    pages = [(size + 0x3FFF) >> 14 for _, size in ranges]
    assert [state["x"][i] for i in (1, 20, 23)] == pages
    assert state["x"][0] == ranges[0][0] and state["x"][2] == 0
    stored = {
        va: int.from_bytes(bytes.fromhex(data), "little")
        for m, _, va, n, data in own["accesses"]
        if m == "w"
    }
    assert stored[base + 0xA51A0] == 1
    assert stored[r["record"] + 0xDC0] == r["cpu_id"]
    for i, (address, _) in enumerate(ranges):
        assert stored[r["record"] + 0xDD0 + i * 8] == address
    summary.update(
        status="PASS_J717AP_CPU_RANGES",
        template_node=cpu["name"],
        pages=pages,
        subtree_bytes=info["end"] - info["start"],
        input_branch=info["branch"],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument(
        "--template",
        type=Path,
        default=Path("../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload"),
    )
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-name", default="C-v2")
    args = parser.parse_args()
    assert load(SOURCE / "dt/C-v1/checks.json")["status"] == "PASS_SECOND_DT_RETURN"
    for name in ("original-tree", "j717ap-cpus"):
        out = args.output / name
        out.mkdir(parents=True, exist_ok=True)
        if name == "original-tree":
            parent = SOURCE / "dt"
            case = load(parent / "input.json.gz")
        else:
            case, parent = with_cpus(out, args.template)
        case["helper_ranges"] += [[START, 0x896B8], [0x72DFC, 0x731F0]]
        case["context_scope"] = "boot CPU lookup: " + name
        ip = out / "input.json.gz"
        if not ip.exists():
            compressed(ip, case)
        assert load(ip) == case
        tp = out / "target.json.gz"
        if not tp.exists():
            compressed(tp, original(case, load(parent / "target.json.gz")))
        target = load(tp)
        print(
            name, hex(target["stop"] - f.base(case)), target["instructions"], len(target["accesses"])
        )
        if not args.targets_only:
            compare(case, target, parent, out, args.reference_name)


if __name__ == "__main__":
    main()
