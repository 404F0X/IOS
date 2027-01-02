"""J717AP /defaults control from the raw BootArgs of the active 2048-ASID case."""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

import pmap_bootstrap_dt_check as active
import pmap_bootstrap_virtual_check as virtual
import arm_vm_sptm_composed_check as boot
from pmap_bootstrap_dt_check import B, KC, load, save, compressed, memory
from early_map_inventory_check import replay_read_proof

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from research.sptm_startup_memory.device_tree import project_template

NAME = "j717ap-defaults-to-phystokv"
PV = ("pmap-pv-count", "pmap-kern-pv-count", "pmap-kern-pv-min")


def read(cells, address, size):
    return bytes(cells[address + j] for j in range(size))


def raw_input(q, firmware, out):
    raw = load(q / "pmap-bootstrap-virtual/ancestor-asids-2048/raw-input.json.gz")
    cells = memory(raw["blocks"])
    base = raw["tree_address"]
    old, node, offset = boot.shared_tree()
    assert read(cells, base, raw["tree_size"]) == old
    assert read(cells, boot.handoff.BOOT + 0x60, 12) == struct.pack("<QI", base, len(old))
    assert read(cells, boot.handoff.SPTM + 0x68, 8) == struct.pack("<Q", 2048)
    blob = firmware.read_bytes()
    spans = {}
    projected, _, nodes = project_template(blob, node_spans=spans)
    path = "/device-tree/defaults"
    lo, hi = spans[path]
    subtree = blob[lo:hi]
    assert subtree == projected[lo:hi] and struct.unpack_from("<II", subtree) == (31, 0)
    props = nodes[path]
    assert not set(PV).intersection(props)
    assert len(props["pmap-io-ranges"]) == 88 * 24
    tree = bytearray(old + subtree)
    struct.pack_into("<I", tree, 4, 2)
    assert tree[offset : offset + len(node)] == node
    assert raw["shared_actor_inputs"]["memory_map_address"] == base + offset
    assert not any(a in cells for a in range(base + len(old), base + len(tree)))
    cells.update(enumerate(tree, base))
    raw["blocks"] = boot.blocks(cells)
    boot.put(raw, boot.handoff.BOOT + 0x68, len(tree), 4)
    raw.update(tree_size=len(tree), name=NAME)
    raw["dt_input"].update(
        firmware=str(firmware),
        path=path,
        span=[lo, hi],
        appended_after_chosen=len(old),
        property_count=len(props),
        template_io_rows=88,
        raw_io_source="separate software SPTM Args",
        native_boot_admission=False,
    )
    ip = out / "raw-input.json.gz"
    if ip.exists():
        cached = load(ip)
        assert cached["blocks"] == raw["blocks"], "changed raw DT requires fresh prefix outputs"
    else:
        save(out / "tree.json", raw["dt_input"])
        compressed(ip, raw)
    return raw


def resume(q, raw, blocks, own, out):
    """Replay the three active pmap stages only while all ordered reads agree."""
    actor = dict(raw, blocks=blocks)
    counts = {}
    for directory, name in (
        ("frame", "software-active-entry-frame-producer"),
        ("lock-group", active.group.NAME),
        ("kernel", active.kernel.NAME),
    ):
        parent = q / ("pmap-bootstrap-" + directory)
        path = parent / "C-v2" / (name + "-C.json.gz") if own else parent / (name + "-target.json.gz")
        counts[directory] = len(replay_read_proof(actor, load(path)["accesses"]))
    label = "own-input" if own else "input"
    current = load(q / "pmap-bootstrap-dt" / (label + ".json.gz"))
    cells = memory(actor["blocks"])
    base, size = raw["tree_address"], raw["tree_size"]
    dt = boot.dt
    for address, width, expected in [
        (boot.handoff.BOOT + 0x68, 4, size),
        (boot.handoff.BOOT_COPY + 0x68, 4, size),
        (dt.PE + 16, 8, size),
        (dt.ROOT, 8, base),
        (dt.SIZE, 8, size),
        (dt.END, 8, base + size),
        (dt.INITIALIZED, 4, 1),
        (B + 0x79D9018, 8, base),
        (B + 0x79D9020, 8, size),
    ]:
        assert int.from_bytes(read(cells, address, width), "little") == expected, hex(address)
    old = memory(current["blocks"])
    diff = {a for a, v in old.items() if cells[a] != v}
    assert set(cells) - set(old) == set(range(base + current["tree_size"], base + size))
    length_fields = (
        boot.handoff.BOOT + 0x68,
        boot.handoff.BOOT_COPY + 0x68,
        dt.PE + 16,
        dt.SIZE,
        dt.END,
        B + 0x79D9020,
    )
    assert diff == {base + 4} | {a + j for a in length_fields for j in (0, 1)}
    assert current["entry"] == active.ENTRY
    save(
        out / (label + "-replay.json"),
        dict(
            ordered_effects=counts,
            changed_bytes=[hex(a) for a in sorted(diff)],
            added_bytes=len(cells) - len(old),
        ),
    )
    current.update(name=NAME, blocks=actor["blocks"], tree_size=size, dt_input=raw["dt_input"])
    compressed(out / (label + ".json.gz"), current)
    return current


def check_reference(q, raw, manifest, stages, target, w, out, version):
    prefix = out / "prefix" / "C-v1"
    prefix.mkdir(exist_ok=True)
    cp = prefix / "to-offsets-C.json.gz"
    if not cp.exists():
        compressed(cp, boot.reference(virtual.build(prefix), raw, manifest, stages))
    produced = load(cp)
    summary = boot.compare_prefix(raw, manifest, stages, produced, prefix, pmap_entry=False)
    save(prefix / "checks.json", summary)
    entry = next(c for c in load(q / "pmap-bootstrap-frame/own-inputs.json.gz") if "pauth" in c)
    call = produced["result"]["pending"]
    assert call["target"] == entry["entry"] and call["return_pc"] == entry["registers"][30]
    assert call["arguments"][0] == entry["registers"][0]
    c = resume(q, raw, produced["blocks"], True, out)
    co = out / version
    co.mkdir(exist_ok=True)
    cp = co / (NAME + "-C.json.gz")
    if not cp.exists():
        compressed(cp, active.reference(active.build(co), c, w))
    g = load(cp)
    row = active.compare(c, target, g, co / "difference.json", w, expected_lookup=(1, 5, 5))
    node = c["tree_address"] + c["dt_input"]["appended_after_chosen"]
    slot = c["registers"][2]
    found = [a for a in target["accesses"] if a[1] in (B + 0x8700C20, B + 0x814CC9C)]
    assert found == [
        [mode, B + pc, slot, 8, struct.pack("<Q", node).hex()]
        for mode, pc in (("w", 0x8700C20), ("r", 0x814CC9C))
    ]
    # At each property entry the guest reads the node's property count.
    # The last three searches must each visit all 31 length fields in order.
    cells = memory(c["blocks"])
    for key, offset in zip(PV, (0x705B072, 0x705B0B6, 0x705B104), strict=True):
        assert read(cells, B + offset, len(key) + 1) == key.encode() + b"\0"
    scans = []
    for mode, pc, address, width, value in target["accesses"]:
        if pc == B + 0x8700DB4 and address == node:
            scans.append([])
        if pc == B + 0x8700DF8 and scans:
            scans[-1].append(address)
    cursor = node + 8
    lengths = []
    for _ in range(31):
        lengths.append(cursor + 32)
        n = int.from_bytes(read(cells, cursor + 32, 4), "little")
        cursor += 36 + ((n + 3) & ~3)
    assert cursor == c["tree_address"] + c["tree_size"]
    assert len(scans) == 4 and scans[1:] == [lengths] * 3
    baseline = load(q / "pmap-bootstrap-dt/C-v2/checks.json")["row"]
    for field in ("io_count", "io_ranges", "pending", "SP", "stop"):
        assert row[field] == baseline[field], field
    checks = dict(
        status="PASS_J717AP_DEFAULTS_ACTIVE_LOOKUP",
        prefix=summary,
        row=row,
        lookup_node=hex(node),
        result_slot=hex(slot),
        absent_pv_keys=PV,
        property_lengths_visited=[len(scan) for scan in scans],
        template_io_rows=88,
        io_inventory_source="separate software SPTM Args",
        native_boot_admission=False,
    )
    save(co / "checks.json", checks)
    print(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--q", type=Path, default=Path("../.."))
    parser.add_argument("--firmware", type=Path, default=Path("../recovered-artifacts/firmware"))
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-name", default="C-v1")
    args = parser.parse_args()
    q = args.q
    out = q / "pmap-bootstrap-defaults"
    prefix = out / "prefix"
    prefix.mkdir(parents=True, exist_ok=True)
    k = KC(args.firmware / "build-21G93/kernel/kernelcache.release.ipad16.payload")
    raw = raw_input(q, args.firmware / "DeviceTree.j717ap.im4p.payload", out)
    a = argparse.Namespace(
        output=prefix,
        q=q,
        pmap_shared=True,
        reuse_from=q / "pmap-bootstrap-virtual/ancestor-asids-2048",
    )
    manifest, stages = boot.targets(k, a, raw, through_offsets=True)
    final = stages[-1][1]
    ancestor = load(a.reuse_from / "pmap-initialize-target.json.gz")
    assert final["stop"] == active.frame.ENTRY and final["frame"] == ancestor["initial_frame"]
    w, d, receipt = active.bind(k)
    save(out / "source.json", receipt)
    tp = out / (NAME + "-target.json.gz")
    if not tp.exists():
        t = resume(q, raw, final["blocks"], False, out)
        compressed(tp, active.group.original(t, w, d))
    target = load(tp)
    print(
        dict(
            changed=[s["name"] for s in manifest if not s["reused"]],
            words=target["instructions"],
            stop=hex(target["stop"]),
            strict=target["strict"],
        )
    )
    if args.targets_only:
        return
    check_reference(q, raw, manifest, stages, target, w, out, args.reference_name)


if __name__ == "__main__":
    main()
