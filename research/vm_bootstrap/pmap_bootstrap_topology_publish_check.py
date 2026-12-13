"""Consume the two cluster offsets' live topology, find the chip revision and run both MSRs."""

from __future__ import annotations

import argparse
import ctypes as C
import struct
from pathlib import Path

from unicorn import arm64_const as ar

import pmap_bootstrap_topology_rows_check as rows
from pmap_bootstrap_cpu_selection_check import (
    B,
    KC,
    boot,
    compressed,
    cpu,
    group,
    load,
    memory,
    save,
    section,
)

dt = boot.dt
selection = rows.selection
FIND = B + 0x8700834
CURSOR = B + 0xABF8468
REVISION = B + 0x705CF4A
STOP = B + 0x815C324
MSRS = {
    B + 0x815C31C: (0xD51BD048, "tpidr_el0", ar.UC_ARM64_REG_TPIDR_EL0),
    B + 0x815C320: (0xD51BD07F, "tpidrro_el0", ar.UC_ARM64_REG_TPIDRRO_EL0),
}


class Publication(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in ("search_cursor", "arm_io", "tpidr_el0", "tpidrro_el0")]


def bind(k, out):
    words, decoded, _ = dt.bind(k)
    extra, disassembly, _ = dt.vr.source(k, [selection.PARSE, FIND])
    words.update(extra)
    decoded.update(disassembly)
    cold = {}
    evidence = []
    for address, size in [(CURSOR, 8), (REVISION, 14)]:
        data, proof = section(k, address, size)
        rows.put(cold, address, data)
        evidence.append(dict(address=address, data=data.hex(), source=proof))
    assert cpu.read(cold, REVISION, 14) == b"chip-revision\0"
    save(
        out / "source.json",
        dict(
            build="21G93",
            entry=rows.END,
            stop=STOP,
            declarations=evidence,
            words=[[pc, v.hex(), *decoded[pc]] for pc, v in sorted(words.items())],
            public=[
                "osfmk/arm64/machine_routines.c:983-995,1173-1193",
                "pexpert/gen/device_tree.c:283-328",
            ],
        ),
    )
    return words, decoded, cold


def build(out):
    lib = rows.build(out, [rows.HERE / "secure_dt.c"])
    lib.vm_secure_dt_reference.argtypes = [
        C.POINTER(dt.Bus),
        dt.U,
        C.POINTER(dt.U),
        dt.U,
        dt.U,
        C.c_uint,
        dt.Invoke,
        C.c_void_p,
        C.POINTER(dt.Result),
    ]
    lib.vm_boot_topology_publish.argtypes = [
        C.c_void_p,
        C.c_size_t,
        C.c_uint64,
        C.c_void_p,
        C.c_void_p,
        C.POINTER(Publication),
    ]
    return lib


def msr(machine, pc, op, word, events):
    expected, name, reg = MSRS[pc]
    assert op == "msr" and word == expected
    # Give a zero write a distinct prior value. Both instructions execute on
    # the same CPU as the DT traversal, and the result is read from that CPU.
    machine.reg_write(reg, 0xA55A)
    machine.emu_start(pc, 0, count=1)
    assert machine.reg_read(ar.UC_ARM64_REG_PC) == pc + 4
    events.append(dict(kind="msr", pc=pc, word=word, register=name, value=machine.reg_read(reg)))
    return True


def as_input(base, cells, frame):
    return dict(
        base,
        entry=rows.END,
        stop_pc=STOP,
        blocks=cpu.blocks(cells),
        registers=frame["x"],
        sp=frame["sp"],
        initial_q=frame["q"],
        initial_nzcv=frame["nzcv"] << 28,
        component_scope="post-iteration topology ABI, stops before stack guard",
        dt_base_registers_from="exhaustion-target.json.gz",
        msr_initial_value=0xA55A,
    )


def append_arm_io(cells, address, old_size, subtree):
    assert int.from_bytes(cpu.read(cells, address + 4, 4), "little") == 3
    rows.put(cells, address + 4, struct.pack("<I", 4))
    end = address + old_size
    assert all(end + i not in cells for i in range(len(subtree)))
    rows.put(cells, end, subtree)


def execute(out, label, arg, words, decoded):
    source, target = out / (label + "-input.json.gz"), out / (label + "-target.json.gz")
    if target.exists():
        assert arg == load(source)
        return load(target)
    compressed(source, arg)
    guest = group.original(arg, words, decoded, system=msr, limit=80000)
    assert guest["status"] == 0 and guest["stop"] == arg["stop_pc"], (
        label,
        hex(guest["stop"]),
        guest["strict"],
        guest["pending"][:1],
    )
    compressed(target, guest)
    return guest


def republish(out, base, tc, cc, subtree, words, decoded, lib):
    # Independent DT-init ABI. Only the root child count and the appended
    # subtree differ. The two actors retain their own accumulated CPU rows.
    for cells in (tc, cc):
        append_arm_io(cells, base["tree_address"], base["tree_size"], subtree)
    base.update(
        tree_size=base["tree_size"] + len(subtree),
        secure_dt_profile=7,
        arm_io_appended=True,
        init_scope="explicit SecureDTInit input, boot args not consumed",
    )
    guest = execute(out, "dt", dt.init_abi(dict(base, blocks=cpu.blocks(tc))), words, decoded)
    own = dt.reference(lib, dt.init_abi(dict(base, blocks=cpu.blocks(cc))))
    assert own["status"] == 0 and guest["accesses"] == own["accesses"]
    compressed(out / "C-v1/dt-C.json.gz", own)
    return memory(guest["blocks"]), memory(own["blocks"]), guest["instructions"]


def reference(lib, cc):
    address, size, end, active = struct.unpack("<QQQI", cpu.read(cc, dt.ROOT, 28))
    assert active == 1 and address + size == end
    tree = cpu.read(cc, address, size)
    info = C.create_string_buffer(cpu.read(cc, selection.INFO, 0x70), 0x70)
    cpus = cpu.read(cc, selection.ROWS, 10 * 0x78)
    result = Publication()
    assert lib.vm_boot_topology_publish(tree, size, address, info, cpus, C.byref(result)) == 1
    rows.put(cc, selection.INFO, bytes(info))
    rows.put(cc, CURSOR, struct.pack("<Q", result.search_cursor))
    return {key: getattr(result, key) for key, _ in Publication._fields_}


def run(root, out, name, lib, words, decoded, cold, subtree=b""):
    case = out / (name + ("-arm-io" if subtree else ""))
    co = case / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    parent = root / name
    base = load(parent / "offsets-input.json.gz")
    last = load(parent / "offsets-target.json.gz")
    exhausted = load(parent / "exhaustion-target.json.gz")
    assert last["stop"] == rows.END and exhausted["stop"] == rows.TAIL
    # The offset ABI used fresh scratch registers. Rejoin the live DT bases
    # from the last iteration. The offset block consumes and changes neither.
    frame = last["frame"]
    assert not any("x22" in decoded[pc][1] or "x23" in decoded[pc][1] for pc in last["trace"])
    frame["x"][22:24] = exhausted["frame"]["x"][22:24]
    assert frame["x"][22:24] == [dt.ROOT & ~0xFFF] * 2
    tc = memory(last["blocks"])
    cc = memory(load(parent / "C-v1/offsets-C.json.gz")["blocks"])
    for cells in (tc, cc):
        assert cold.keys().isdisjoint(cells)
        cells.update(cold)
    init_words = 0
    if subtree:
        tc, cc, init_words = republish(case, base, tc, cc, subtree, words, decoded, lib)
    compressed(
        co / "own-input.json.gz",
        dict(blocks=cpu.blocks(cc), parent=str(parent / "C-v1/offsets-C.json.gz")),
    )
    guest = execute(case, "publish", as_input(base, tc, frame), words, decoded)
    result = reference(lib, cc)
    compressed(co / "publish-C.json.gz", dict(blocks=cpu.blocks(cc), publication=result))
    target = memory(guest["blocks"])
    compared = rows.compare_public(target, cc)
    arm_io = int.from_bytes(cpu.read(target, rows.SP + 0x78, 8), "little")
    assert arm_io == result["arm_io"] == (base["tree_address"] + 14560 if subtree else 0)
    revision = int.from_bytes(cpu.read(cc, selection.INFO + 0x38, 4), "little")
    assert revision == (0 if subtree else 0xFF)
    assert (B + 0x815C35C in guest["trace"]) == bool(subtree)
    writes = [e for e in guest["architecture_events"] if e["kind"] == "msr"]
    assert [(e["pc"], e["value"]) for e in writes] == [
        (pc, result[item[1]]) for pc, item in MSRS.items()
    ]
    assert result["tpidr_el0"] == (0x1006 if name == "ten-running6" else 0)
    assert result["tpidrro_el0"] == 0
    assert guest["frame"]["sp"] == rows.SP and selection.REGISTER not in guest["trace"]
    report = dict(
        status="PASS_TOPOLOGY_PUBLICATION",
        case=case.name,
        stop=hex(STOP),
        original_words=guest["instructions"],
        initialization_words=init_words,
        accesses=len(guest["accesses"]),
        public_ram_bytes=compared,
        lookup_calls=guest["trace"].count(FIND),
        tree_bytes=base["tree_size"],
        arm_io=hex(arm_io),
        search_cursor=hex(result["search_cursor"]),
        revision=revision,
        tpidr_el0=hex(result["tpidr_el0"]),
        tpidrro_el0=result["tpidrro_el0"],
        msrs_executed=len(writes),
        registration_executed=False,
        parser_returned=False,
    )
    save(co / "checks.json", report)
    print(case.name, report["status"], report["original_words"], revision, report["tpidr_el0"])
    return report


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
    args = parser.parse_args()
    parent = args.q / "pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection"
    out = parent / "topology-publication"
    out.mkdir(parents=True, exist_ok=True)
    bound = bind(KC(args.kernel), out)
    lib = build(out / "C-v1")
    inputs = (parent / "topology-rows", out)
    reports = [run(*inputs, name, lib, *bound) for name, *_ in rows.CASES]
    template = args.kernel.parents[2] / "DeviceTree.j717ap.im4p.payload"
    spans = {}
    blob, edits, nodes = cpu.project_template(template.read_bytes(), node_spans=spans)
    path = "/device-tree/arm-io"
    start, end = spans[path]
    assert nodes[path]["chip-revision"] == bytes(4)
    save(
        out / "arm-io.json",
        dict(
            template=str(template),
            path=path,
            span=[start, end],
            length_flags_cleared=[e for e in edits if start <= e["offset"] < end],
        ),
    )
    reports.append(run(*inputs, "ten-running6", lib, *bound, subtree=blob[start:end]))
    save(out / "checks.json", dict(status="PASS", cases=reports))


if __name__ == "__main__":
    main()
