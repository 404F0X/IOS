"""J717AP CPU physical IDs from individual ml_parse_cpu_topology row entries."""

from __future__ import annotations

import argparse
import ctypes as C
import struct
from pathlib import Path

import pmap_bootstrap_at_check as ap
import secure_dt_check as dt
from pmap_bootstrap_at_check import B, KC, cpu, group, load, memory, phys, save, compressed, section

BEGIN, END = B + 0x815BA2C, B + 0x815BA60
ROWS = B + 0x7A64CF8
STRIDE = 0x78
MAX_DIE = B + 0x7A6524C
ROOT = B + 0x7AD53D8
TREE, SP = 0x66000000, 0x66100000
NAME = "percpu-physical-id"
NEXT = B + 0xA8C8CC4


def bind(k, out):
    words, decoded, _ = dt.bind(k)
    cs = dt.Cs(dt.CS_ARCH_ARM64, dt.CS_MODE_ARM)
    for lo, hi in ((BEGIN, END), (B + 0x815C668, B + 0x815C77C)):
        for pc in range(lo, hi, 4):
            words[pc] = k.word(pc)[0]
            op = next(cs.disasm(words[pc], pc))
            decoded[pc] = (op.mnemonic, op.op_str)
    save(
        out / "source.json",
        dict(
            build="21G93",
            entry=BEGIN,
            stop=END,
            source="xnu-10063.141.1/osfmk/arm64/machine_routines.c:1058..1067",
            words=[[pc, raw.hex(), *decoded[pc]] for pc, raw in sorted(words.items())],
        ),
    )
    return words, decoded


def row_input(k, firmware, parent):
    # A standalone component ABI. DT globals here address only /cpus.
    spans = {}
    tree, _, nodes = cpu.project_template(firmware.read_bytes(), node_spans=spans)
    path = "/device-tree/cpus"
    start, end = spans[path]
    subtree = tree[start:end]
    entries = []
    for i in range(10):
        p = f"{path}/cpu{i}"
        lo, hi = spans[p]
        assert start < lo < hi <= end and "die-id" not in nodes[p]
        entries.append(dict(path=p, child=TREE + lo - start, end=TREE + hi - start))
    assert len(subtree) == 10532 and struct.unpack_from("<I", subtree, 4)[0] == len(entries)
    blocks = []

    def put(address, data):
        blocks.append(dict(address=address, data=data.hex()))

    put(TREE, subtree)
    put(ROOT, struct.pack("<Q", TREE))
    put(ROOT + 16, struct.pack("<Q", TREE + len(subtree)))
    put(SP - 0x400, b"\xcc" * 0x400)
    put(ROWS, b"\xa5" * (STRIDE * len(entries)))
    put(MAX_DIE, bytes(4))
    receipts = []
    for address, size in ((B + 0x70AFEE5, 4), (B + 0x815C780, 32)):
        data, receipt = section(k, address, size)
        put(address, data)
        receipts.append(receipt)
    previous = load(parent / "input.json.gz")
    assert int.from_bytes(cpu.read(memory(previous["blocks"]), B + 0x7A65250, 8), "little") == ROWS
    return dict(
        entry=BEGIN,
        stop_pc=END,
        sp=SP,
        initial_q="a5" * 512,
        initial_nzcv=0,
        blocks=blocks,
        pauth=previous["pauth"],
        architecture={},
        children=entries,
        firmware=str(firmware),
        projected_span=[start, end],
        sections=receipts,
        explicit_row_abi=True,
        topology_loop_completed=False,
        native_boot_admission=False,
    )


def publish(c, words, decoded):
    phases = []
    actor = dict(c)
    for i, node in enumerate(c["children"]):
        x = [0x100 + j for j in range(30)] + [0x7FFF8E00]
        x[8], x[21], x[24], x[25], x[26] = 0, i, STRIDE, ROWS, node["child"]
        actor["registers"] = x
        t = group.original(actor, words, decoded)
        assert t["status"] == 0 and t["stop"] == END, (hex(t["stop"]), t["strict"])
        assert t["frame"]["sp"] == SP
        dest = ROWS + i * STRIDE + 4
        assert t["frame"]["x"][28] == dest
        stores = [a for a in t["accesses"] if a[0] == "w" and a[1] == END - 4]
        assert len(stores) == 1 and stores[0][2:4] == [dest, 4]
        loads = [a for a in t["accesses"] if a[0] == "r" and a[1] == B + 0x815C724]
        assert len(loads) == 1 and node["child"] <= loads[0][2] <= node["end"] - 4, loads
        assert loads[0][3:] == stores[0][3:]
        phases.append(
            {
                key: t[key]
                for key in (
                    "initial_frame",
                    "frame",
                    "trace",
                    "instructions",
                    "architecture_events",
                    "accesses",
                )
            }
        )
        actor["blocks"] = t["blocks"]
    return dict(phases=phases, blocks=actor["blocks"])


def compare_rows(out, c, t, lib):
    cells = memory(c["blocks"])
    tree = cpu.read(cells, TREE, c["projected_span"][1] - c["projected_span"][0])
    rows = bytearray(cpu.read(cells, ROWS, 10 * STRIDE))
    lib.topology_dt_phys_ids.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p]
    assert lib.topology_dt_phys_ids(tree, len(tree), (C.c_ubyte * len(rows)).from_buffer(rows)) == 0
    observed = memory(t["blocks"])
    ids = []
    for i in range(10):
        offset = i * STRIDE + 4
        data = bytes(rows[offset : offset + 4])
        assert data == cpu.read(observed, ROWS + offset, 4)
        ids.append(int.from_bytes(data, "little"))
    assert len(set(ids)) == 10
    report = dict(
        status="PASS",
        row_entries=len(ids),
        phys_ids=ids,
        original_words=sum(p["instructions"] for p in t["phases"]),
        row_stride=STRIDE,
        field_offset=4,
        dt_actor_independent=True,
        topology_loop_completed=False,
    )
    save(out / "checks.json", report)
    print(report)
    return bytes(rows[4:8])


def active_input(parent, own, field):
    c, prior = ap.resume_frame(parent, own, "C-v1", ap.NAME)
    assert prior["strict"] == [[1, ap.TOPOLOGY, ROWS + 4, 4]]
    assert c["registers"][8] == ROWS and c["registers"][19] == 0
    cells = memory(c["blocks"])
    assert all(a not in cells for a in range(ROWS + 4, ROWS + 8))
    c["blocks"].append(dict(address=ROWS + 4, data=field.hex()))
    c.update(
        name=NAME,
        entry=ap.TOPOLOGY,
        stop_pc=NEXT,
        ap_final=prior["ap_final"],
        topology_source="independent J717AP /cpus row 0 field only",
        topology_loop_completed=False,
    )
    return c


def consume(parent, k, lib, target_field, own_field):
    out = parent / "cpu-id"
    out.mkdir(exist_ok=True)
    source = load(parent.parents[1] / "source.json")
    bound = [
        row
        for row in source["words"]
        if ap.TOPOLOGY <= row[0] < ap.TOPOLOGY + 8 or B + 0x87274C4 <= row[0] < B + 0x87274D8
    ]
    words = {pc: k.word(pc)[0] for pc, *_ in bound}
    decoded = {pc: (op, args) for pc, raw, op, args in bound}
    assert len(words) == 7 and all(words[pc].hex() == raw for pc, raw, *_ in bound)
    tp = out / (NAME + "-target.json.gz")
    if not tp.exists():
        c = active_input(parent, False, target_field)
        compressed(out / "input.json.gz", c)
        compressed(tp, group.original(c, words, decoded))
    target = load(tp)
    assert target["stop"] == NEXT and target["status"] == 0 and target["instructions"] == 7
    co = out / "C-v1"
    co.mkdir(exist_ok=True)
    cp = co / (NAME + "-C.json.gz")
    if not cp.exists():
        c = active_input(parent, True, own_field)
        compressed(co / "own-input.json.gz", c)
        compressed(cp, phys.reference(lib, c, words))
    c = load(co / "own-input.json.gz")
    own = load(cp)
    report = phys.compare_state(c, target, own, co / "difference.json")
    f = own["state"]["cpu"]
    assert own["result"]["returned"] == 0 and f["sp"] == c["sp"]
    assert f["x"][0] == int.from_bytes(own_field, "little") and f["x"][30] == B + 0x814ED40
    assert own["accesses"] == [["r", ap.TOPOLOGY, ROWS + 4, 4, own_field.hex(), 0]]
    report.update(
        phys_id=f["x"][0],
        stop=hex(NEXT),
        lr=hex(f["x"][30]),
        tree_size=c["tree_size"],
        topology_loop_completed=False,
        percpu_returned=False,
    )
    save(co / "checks.json", report)
    print(c["tree_size"], report["status"], report["new_original_words"], report["stop"])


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
    parents = [args.q / folder / "zero/thread/ap/mapped" for folder in ap.PARENTS]
    out = parents[0] / "topology-rows"
    out.mkdir(exist_ok=True)
    k = KC(args.kernel)
    tp = out / "rows-target.json.gz"
    if not tp.exists():
        c = row_input(k, args.kernel.parents[2] / "DeviceTree.j717ap.im4p.payload", parents[0])
        compressed(out / "input.json.gz", c)
        compressed(tp, publish(c, *bind(k, out)))
    c = load(out / "input.json.gz")
    t = load(tp)
    lib = phys.build_library(
        out, extra_sources=[phys.HERE.parent / "ane_sender/initializer_registry_topology.c"]
    )
    own_field = compare_rows(out, c, t, lib)
    target_field = cpu.read(memory(t["blocks"]), ROWS + 4, 4)
    for parent in parents:
        consume(parent, k, lib, target_field, own_field)


if __name__ == "__main__":
    main()
