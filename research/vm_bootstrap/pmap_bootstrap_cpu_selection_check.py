"""BootArgs copy, PE initialization and the first XNU CPU topology registration input."""

from __future__ import annotations

import argparse
import ctypes as C
import struct
from pathlib import Path

import pmap_bootstrap_cpu_entries_check as entries
from pmap_bootstrap_cpu_entries_check import boot, cpu, phys, pte, group, topology
from pmap_bootstrap_at_check import B, KC, compressed, load, memory, save, section

INFO = B + 0x7A65238
CLUSTERS = B + 0x7A651A8
ROWS = topology.ROWS
CORRECT = B + 0x7A64CF4
PARSE = B + 0x815B764
REGISTER = B + 0x815B890
MASTER = entries.MASTER
PUBLISH = entries.SELECT
STACK = 0x66100000
FULL = (1 << 64) - 1
CASES = (
    ("template", None, FULL),
    ("running0", 0, FULL),
    ("running6-mask64", 6, 64),
    ("running9-mask0", 9, 0),
)
REGIONS = (("cpus", ROWS, 10 * 0x78), ("clusters", CLUSTERS, 2 * 0x48), ("info", INFO, 0x70))


def bind(k, out):
    # LC_FUNCTION_STARTS bounds include the argument parser and the DT iterator.
    words, decoded, _ = boot.dt.bind(k)
    for binder in (boot.pe.bind, boot.handoff.bind):
        w, d, _ = binder(k)
        words.update(w)
        decoded.update(d)
    cs = boot.dt.Cs(boot.dt.CS_ARCH_ARM64, boot.dt.CS_MODE_ARM)
    spans = [(PUBLISH, entries.BEGIN)]
    for start in (
        PARSE,
        B + 0x815C668,
        B + 0x87010C0,
        B + 0x870136C,
        B + 0x87017B0,
        B + 0x8701858,
        B + 0x8701AA8,
        B + 0x7FC6950,
        B + 0x7FC68C0,
    ):
        function = k.function(start, "com.apple.kernel")
        assert int(function["entry"], 16) == start
        spans.append((start, int(function["end"], 16)))
    for start, end in spans:
        for pc in range(start, end, 4):
            raw = k.word(pc)[0]
            op = next(cs.disasm(raw, pc))
            words[pc] = raw
            decoded[pc] = (op.mnemonic, op.op_str)
    save(
        out / "source.json",
        dict(
            build="21G93",
            public="osfmk/arm64/machine_routines.c:965..1147",
            entry=PARSE,
            stop=REGISTER,
            words=[[pc, v.hex(), *decoded[pc]] for pc, v in sorted(words.items())],
        ),
    )
    return words, decoded


def compose_tree(raw, firmware, running):
    spans = {}
    blob, _, nodes = cpu.project_template(firmware.read_bytes(), node_spans=spans)
    root = "/device-tree/cpus"
    begin, end = spans[root]
    subtree = bytearray(blob[begin:end])
    assert len(subtree) == 10532
    edit = None
    for i in range(10):
        path = f"{root}/cpu{i}"
        lo, hi = spans[path]
        assert nodes[path]["state"] == b"waiting\0"
        if running == i:
            # Match the serialized property header within the selected child.
            header = b"state".ljust(32, b"\0") + struct.pack("<I", 8)
            offset = blob.index(header + b"waiting\0", lo, hi) + len(header)
            edit = dict(path=path, offset=offset, old="waiting", new="running")
            subtree[offset - begin : offset - begin + 8] = b"running\0"
    addr = raw["tree_address"]
    tree = bytearray(cpu.read(memory(raw["blocks"]), addr, raw["tree_size"]))
    assert len(tree) == 4028 and struct.unpack_from("<I", tree, 4)[0] == 2
    struct.pack_into("<I", tree, 4, 3)
    return tree + subtree, edit


def raw_input(k, linear, firmware, running, mask):
    raw = load(linear / "raw-input.json.gz")
    tree, edit = compose_tree(raw, firmware, running)
    start = raw["tree_address"]
    # The first two components take raw function arguments and share memory.
    # Retain the software BootArgs bytes and the producer's relocated pointers.
    source = memory(raw["blocks"])
    handoff = boot.handoff
    c = handoff.inputs()[0]
    cells = memory(c["blocks"])
    bootargs = bytearray(cpu.read(source, handoff.BOOT, 0x480))
    assert bootargs[0x6C] == 0 and struct.unpack_from("<Q", bootargs, 0x60)[0] == start
    struct.pack_into("<I", bootargs, 0x68, len(tree))
    text = b"" if mask == FULL else f"cpumask={mask}".encode()
    bootargs[0x6C : 0x6D + len(text)] = text + b"\0"
    cells.update(enumerate(bootargs, handoff.BOOT))
    c["blocks"] = cpu.blocks(cells)
    c.update(
        tree_address=start,
        tree_size=len(tree),
        template_edit=edit,
        cmdline=text.decode(),
        explicit_software_DT=True,
        pauth=pte.PAUTH,
    )
    boot.pe.declare_inputs(k, c)
    cells = memory(c["blocks"])

    def admit(a, data):
        for address, v in enumerate(data, a):
            assert cells.setdefault(address, v) == v, hex(address)

    admit(start, tree)
    admit(boot.pe.STACK, bytes(0x4000))
    admit(STACK - 0x4000, bytes(0x4000))
    admit(boot.dt.GUARD, cpu.read(source, boot.dt.GUARD, 8))
    fixup = load(linear / "prefix/pointer-fixup-target.json.gz")
    writes = [r for r in fixup["accesses"] if r[0] == "w" and r[2] in (INFO + 0x18, INFO + 0x20)]
    assert [r[2] for r in writes] == [INFO + 0x18, INFO + 0x20]
    ptrs = b"".join(bytes.fromhex(r[4]) for r in writes)
    own = load(linear / "prefix/C-v1/to-offsets-C.json.gz")
    assert cpu.read(memory(own["blocks"]), INFO + 0x18, 16) == ptrs
    assert struct.unpack("<QQ", ptrs) == (ROWS, CLUSTERS)
    receipts = []
    for address, size in [
        (CORRECT, 1),
        (ROWS, 10 * 0x78),
        (CLUSTERS, 2 * 0x48),
        (INFO, 0x70),
        (B + 0x7A65430, 16),
        (B + 0x70AF9B1, 0x550),
        (B + 0x705CD60, 0x100),
        (B + 0x70A6A00, 0x30),
        (B + 0x815C568, 0x100),
        (B + 0x815C780, 32),
        (B + 0x7FC6800, 0x20),
        (MASTER, 4),
        (cpu.CPU, 0x430),
    ]:
        data, proof = section(k, address, size)
        if address == INFO:
            data = data[:0x18] + ptrs + data[0x28:]
        admit(address, data)
        receipts.append(dict(address=address, size=size, source=proof))
    c.update(
        blocks=cpu.blocks(cells),
        declarations=receipts,
        pointer_source="linear/prefix/pointer-fixup target and C-v1",
        pointer_writes=writes,
    )
    return c


def stage_input(raw, blocks, stage):
    if stage == "copy":
        abi = boot.handoff.abi(raw, boot.handoff.COPY)
        end = boot.handoff.COPY_END
    elif stage == "pe":
        abi = boot.pe.abi(raw, boot_args=boot.handoff.BOOT_COPY, sp=boot.pe.SP)
        end = boot.dt.PUBLISHED
    else:
        if stage == "parse" and raw["cmdline"]:
            blocks = blocks + [raw["argument_table"]]
        x = [0x100 + i for i in range(30)] + [0x7FFF8E00]
        abi = dict(
            entry=PARSE if stage == "parse" else PUBLISH,
            sp=STACK if stage == "parse" else 0x7E7F00,
            registers=x,
            initial_q="a5" * 512,
            initial_nzcv=0,
        )
        end = REGISTER if stage == "parse" else entries.BEGIN
    return dict(raw, blocks=blocks, stop_pc=end, **abi)


def targets(out, raw, words, decoded):
    def no_system(machine, pc, op, word, events):
        raise RuntimeError((hex(pc), op))

    blocks = raw["blocks"]
    results = {}
    for stage in ("copy", "pe", "parse", "master"):
        if stage == "master" and raw["template_edit"] is None:
            break
        arg = stage_input(raw, blocks, stage)
        path = out / (stage + "-target.json.gz")
        if not path.exists():
            if stage in ("copy", "pe"):
                t = boot.layout.original(arg, words, decoded)
            else:
                t = group.original(arg, words, decoded, system=no_system, limit=80000)
            if t["status"] or t["stop"] != arg["stop_pc"]:
                failure = out / ("stop-" + hex(t["stop"]) + ".json.gz")
                if not failure.exists():
                    compressed(failure, t)
                raise RuntimeError(
                    (stage, t["instructions"], hex(t["stop"]), t["strict"], t["pending"][:1])
                )
            compressed(path, t)
        t = load(path)
        blocks = t["blocks"]
        results[stage] = t
    row = results["parse"]
    cells = memory(row["blocks"])
    print(
        out.name,
        "parse",
        row["instructions"],
        "phys",
        cpu.read(cells, ROWS + 4, 4).hex(),
        "boot",
        cpu.read(cells, INFO + 0x28, 16).hex(),
        "config",
        cells[CORRECT],
    )
    return results


def build(co):
    units = ("pmap_bootstrap_cpu_selection.c", "arm_vm_handoff.c", "pe_bootstrap.c", "secure_dt.c")
    lib = phys.build_library(co, extra_sources=[phys.HERE / unit for unit in units])
    sig = [
        C.POINTER(boot.Bus),
        boot.U,
        C.POINTER(boot.U),
        boot.U,
        boot.U,
        C.c_uint,
        boot.Invoke,
        C.c_void_p,
    ]
    lib.vm_arm_vm_handoff_reference.argtypes = sig + [C.POINTER(boot.handoff.Result)]
    lib.vm_pe_bootstrap_reference.argtypes = sig + [C.POINTER(boot.pe.Result)]
    lib.vm_boot_cpu_rows.argtypes = [
        C.c_void_p,
        C.c_size_t,
        C.c_void_p,
        C.c_void_p,
        C.c_void_p,
        C.c_uint,
        C.c_uint64,
        C.c_void_p,
    ]
    lib.vm_boot_master_cpu.argtypes = [C.c_void_p] * 4
    return lib


def public_accesses(rows):
    result = []
    for mode, pc, a, n, data in rows:
        if (
            boot.handoff.STACK <= a < boot.handoff.STACK + 0x8000
            or boot.pe.STACK <= a < boot.pe.STACK + 0x4000
        ):
            continue
        for j in range(0, n, 8):
            count = min(8, n - j)
            result.append((mode, pc, a + j, count, data[2 * j : 2 * (j + count)]))
    return result


def prefix(raw, targets, lib, co):
    path = co / "pe-C.json.gz"
    if path.exists():
        return load(path)
    current = raw["blocks"]
    summary = {}
    for stage, symbol, kind in (
        ("copy", "arm_vm_handoff", boot.handoff.Result),
        ("pe", "pe_bootstrap", boot.pe.Result),
    ):
        arg = stage_input(raw, current, stage)
        result = boot.prot.protection_reference(lib, arg, "vm_" + symbol + "_reference", kind)
        target = targets[stage]
        assert result["stop"] == target["stop"] and result["strict"] == target["strict"] == []
        rows = public_accesses(result["accesses"])
        assert rows == public_accesses(target["accesses"]), stage
        current = result["blocks"]
        summary[stage] = dict(words=target["instructions"], public_accesses=len(rows))
    c = dict(blocks=current, stages=summary)
    compressed(path, c)
    return c


def compare(folder, raw, targets, lib):
    co = folder / "C-v1"
    co.mkdir(exist_ok=True)
    if (co / "checks.json").exists():
        print(folder.name, "saved", load(co / "checks.json")["status"])
        return
    first = prefix(raw, targets, lib, co)
    cells = memory(first["blocks"])
    guest = targets["parse"]
    observed = memory(guest["blocks"])
    root, size, end = struct.unpack("<QQQ", cpu.read(cells, boot.dt.ROOT, 24))
    assert root == raw["tree_address"] and size == raw["tree_size"] and end == root + size
    assert cpu.read(cells, boot.dt.INITIALIZED, 4) == struct.pack("<I", 1)
    bootargs = int.from_bytes(cpu.read(cells, boot.dt.PE + 8, 8), "little")
    assert bootargs == boot.handoff.BOOT_COPY
    cmdline = cpu.read(cells, bootargs + 0x6C, 1024).split(b"\0", 1)[0].decode()
    mask = int(cmdline.removeprefix("cpumask=")) if cmdline else FULL
    reads = [
        int.from_bytes(bytes.fromhex(value), "little")
        for m, pc, a, n, value in guest["accesses"]
        if pc == B + 0x815B914 and m == "r"
    ]
    assert reads == [mask >> n for n in range(len(reads))] and reads
    # Walk the independent raw /cpus slice, and check the address returned
    # by the full guest SecureDT lookup against its serialization boundary.
    cpus = root + 4028
    assert [
        int.from_bytes(bytes.fromhex(value), "little")
        for m, pc, a, n, value in guest["accesses"]
        if pc == B + 0x815B838 and m == "r"
    ] == [cpus]
    tree = cpu.read(cells, cpus, end - cpus)
    regions = [(C.c_ubyte * n).from_buffer_copy(cpu.read(cells, a, n)) for _, a, n in REGIONS]
    flag = C.c_ubyte(cells[CORRECT])
    count = lib.vm_boot_cpu_rows(tree, len(tree), *regions, 1, mask, C.byref(flag))
    assert count == 1
    for (_, a, n), region in zip(REGIONS, regions, strict=True):
        cells.update(enumerate(bytes(region), a))
    cells[CORRECT] = flag.value
    cells.update(enumerate(b"\xff" * 16, B + 0x7A65430))
    private = (
        (boot.handoff.STACK, boot.handoff.STACK + 0x8000),
        (boot.pe.STACK, boot.pe.STACK + 0x4000),
        (STACK - 0x4000, STACK),
    )
    if cmdline:
        table = raw["argument_table"]
        cells.update(enumerate(bytes.fromhex(table["data"]), table["address"]))

    def differences(other):
        assert cells.keys() == other.keys()
        return [
            [hex(a), cells[a], other[a]]
            for a in cells
            if cells[a] != other[a] and not any(lo <= a < hi for lo, hi in private)
        ]

    diff = differences(observed)
    save(co / "difference.json", dict(public_ram=diff[:32]))
    assert not diff, diff[:10]
    logical, physical = struct.unpack("<II", cpu.read(cells, ROWS, 8))
    assert guest["frame"]["x"][0] == physical
    boot_cpu, boot_cluster = struct.unpack("<QQ", cpu.read(cells, INFO + 0x28, 16))
    report = dict(
        status="PASS",
        prefix=first["stages"],
        parse_words=guest["instructions"],
        cpu_nodes_visited=len(reads),
        logical=logical,
        physical=physical,
        cluster_type=int.from_bytes(cpu.read(cells, ROWS + 0x10, 4), "little"),
        boot_cpu=hex(boot_cpu),
        boot_cluster=hex(boot_cluster),
        config_correct=flag.value,
        mask_sequence=reads,
        template_edit=raw["template_edit"],
        compared_topology_bytes=sum(n for _, _, n in REGIONS),
        registration_pending=True,
        native_boot_admission=False,
    )
    master = (C.c_ubyte * 4).from_buffer_copy(cpu.read(cells, MASTER, 4))
    cpu_data = (C.c_ubyte * 0x430).from_buffer_copy(cpu.read(cells, cpu.CPU, 0x430))
    published = lib.vm_boot_master_cpu(regions[2], regions[0], master, cpu_data)
    assert published == int("master" in targets)
    if published:
        assert (boot_cpu, boot_cluster) == (ROWS, CLUSTERS)
        cells.update(enumerate(bytes(master), MASTER))
        cells.update(enumerate(bytes(cpu_data), cpu.CPU))
        t = targets["master"]
        assert t["frame"]["x"][8] == logical and t["frame"]["x"][23] == cpu.CPU
        assert not differences(memory(t["blocks"]))
        assert [(m, a, n) for m, pc, a, n, d in t["accesses"]] == [
            ("r", INFO + 0x28, 8),
            ("r", boot_cpu, 4),
            ("w", MASTER, 4),
            ("w", cpu.CPU, 2),
        ]
        report.update(master_words=t["instructions"], master=int.from_bytes(master, "little"))
    else:
        assert boot_cpu == boot_cluster == 0
    compressed(co / "selection-C.json.gz", dict(blocks=cpu.blocks(cells), report=report))
    save(co / "checks.json", report)
    print(folder.name, "PASS", len(reads), logical, physical, flag.value, report.get("master"))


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
    p.add_argument("--targets-only", action="store_true")
    args = p.parse_args()
    linear = args.q / "pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear"
    out = linear / "cpu-selection"
    out.mkdir(exist_ok=True)
    k = KC(args.kernel)
    words, decoded = bind(k, out)
    table, proof = section(k, B + 0x8701790, 32)
    literal = dict(address=B + 0x8701790, data=table.hex())
    save(out / "argument-table.json", dict(block=literal, source=proof))
    lib = None if args.targets_only else build(out)
    for name, running, mask in CASES:
        folder = out / name
        folder.mkdir(exist_ok=True)
        ip = folder / "raw-input.json.gz"
        if not ip.exists():
            compressed(
                ip,
                raw_input(
                    k, linear, args.kernel.parents[2] / "DeviceTree.j717ap.im4p.payload", running, mask
                ),
            )
        raw = load(ip)
        raw["argument_table"] = literal
        results = targets(folder, raw, words, decoded)
        if lib is not None:
            compare(folder, raw, results, lib)


if __name__ == "__main__":
    main()
