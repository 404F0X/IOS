"""Continue the source-tree owner callback through its own SART version3.

The five owner stages and7A630..7A684 consume the inherited same-main ADT.
There is no isolated tree input or later DT publication in this continuation.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import struct
import traceback

import sptm_io_owner_check as owner
from sptm_io_defaults_input import _tree as parse_runtime_tree
from sptm_entry_tables_check import walk
from vnode_reference_check import compressed, load, save

io, stacks = owner.io, owner.stacks
PARENT = io.inventory.ROOT / "io-source-ranges/records"
OUT = io.inventory.ROOT / "io-source-owner"
START, END = owner.NODE_RETURN, 0x7A684
NODE = "/device-tree/arm-io/sart-ans"


def tree_info(case, saved):
    """Locate the existing node/version through this actor's current RAM/root."""
    reader = stacks.init.cpu.backing(case, saved)
    bank = saved["software_cpu_bank_after"]

    def read(va, size):
        parts = []
        while size:
            count = min(size, 0x4000 - (va & 0x3FFF))
            pa, _ = walk(reader, bank["ttbr1_el1" if va >> 63 else "ttbr0_el1"], va)
            assert pa is not None, (hex(va), count)
            parts.append(reader.read(pa, count))
            va, size = va + count, size - count
        return b"".join(parts)

    try:
        global_va = io.f.base(case) + 0x589A0
        wrapper = int.from_bytes(read(global_va, 8), "little")
        tree, extent = struct.unpack("<QQ", read(wrapper, 16))
        used, nodes, spans, changes = parse_runtime_tree(lambda off, n: read(tree + off, n), extent)
        assert not changes and len(nodes[NODE]["sart-version"]) == 4
        version = int.from_bytes(nodes[NODE]["sart-version"], "little")
        assert version == 3
        return dict(wrapper=wrapper, wrapper_global=global_va, tree=tree, extent=extent,
            used_bytes=used, node=tree + spans[NODE][0],
            arm_io=tree + spans["/device-tree/arm-io"][0], version=version,
            source="own inherited runtime ADT", DT_publications=0, RAM_writes=0)
    finally:
        reader.close()


def carry(saved, data):
    assert saved["actual_main"] and saved["inherited_ADT"]
    assert not saved["explicit_defaults_input_at_8A004"]
    data = io.carry(saved, data, False)
    data.update(continuation_complete=not data["strict"],
        source_SART_continuation=True, DT_publications=0, isolated_template_lookup=False)
    return data


def version_check(case, parent, target, own, info):
    assert not own["errors"], own["errors"][:3]
    report = stacks.init.cpu.compare_state(target, own)
    base, frame = io.f.base(case), target["frame"]
    assert not target["strict"] and target["stop"] == base + END
    assert frame["x"][0] == 1
    for key in ("post_guard", "guarded_slots", "control_slots", "source_pin"):
        assert target[key] == own[key] == parent[key], key

    def values(offset):
        return [(address, int.from_bytes(bytes.fromhex(raw), "little"))
            for _, pc, address, _, raw in target["accesses"] if pc == base + offset]

    assert values(0x7A640)[0][1] == info["node"]
    assert values(0x7A668)[0][1] == 4
    assert values(0x7A678)[0][1] == info["version"] == 3
    record = values(0x7A67C)[0][1]
    assert values(0x7A680) == [(record + 0x114, 3)]
    protected = [(info["wrapper_global"], 8), (info["wrapper"], 16), (info["tree"], info["extent"])]
    for mode, pc, address, width, _ in target["accesses"]:
        if mode == "w":
            assert all(address + width <= lo or lo + size <= address for lo, size in protected), hex(pc)
    report.update(status="PASS", actual_main=True, outcome="inherited sart-version3 published",
        version=3, node=hex(info["node"]), record=hex(record), version_field=hex(record + 0x114),
        inherited_ADT=True, explicit_defaults_input_at_8A004=False,
        isolated_template_lookup=False, DT_publications=0, SIMD_comparison=False,
        original_prefix_words_reexecuted=0, C_parent_producers_reexecuted=0)
    return report


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    # The existing runner's stage caches retain every actual target while
    # independently resuming its matching C recipient from the selected parent.
    owner.run(args)
    parent, out = args.output / "find-node", args.output / "sart-version"
    co = out / args.reference_name
    co.mkdir(parents=True, exist_ok=True)
    case = load(parent / "input.json.gz")
    for span in ([START, END], [0x7A778, 0x7A794]):
        if span not in case["helper_ranges"]:
            case["helper_ranges"].append(span)
    case["context_scope"] = "same source-tree SART node: version publication7A630..7A684"
    ip = out / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    infos = {}
    for own in ((False,) if args.targets_only else (False, True)):
        actor, filename = ("C", f"{args.reference_name}/C.json.gz") if own else ("original", "target.json.gz")
        saved = load(parent / filename)
        stop = saved["result"]["stop"] if own else saved["stop"]
        state = saved["final_state"] if own else saved["frame"]
        assert stop == io.f.base(case) + START and not saved["strict"]
        assert state["x"][0] == 1
        info = infos[own] = tree_info(case, saved)
        stored_nodes = [int.from_bytes(bytes.fromhex(raw), "little")
            for mode, _, address, width, raw in saved["accesses"]
            if mode == "w" and address == state["sp"] + 0x38 and width == 8]
        assert stored_nodes[-1] == info["node"]
        dest = out / filename
        save(dest.parent / "inherited-node.json", dict(info, actor=actor))
        if not dest.exists():
            data = (io.reference(case, saved, START, END, co) if own else
                    io.original(case, saved, START, END))
            compressed(dest, carry(saved, data))
        data = load(dest)
        assert (data["result"]["stop"] if own else data["stop"]) == io.f.base(case) + END
    target = load(out / "target.json.gz")
    if args.targets_only:
        save(args.output / "targets.json", dict(status="TARGETS_SAVED", stop=hex(target["stop"]),
            final_directory=str(out), DT_publications=0))
        return
    assert infos[False] == infos[True]
    cp = co / "checks.json"
    if not cp.exists():
        save(cp, version_check(case, load(parent / "target.json.gz"), target,
            load(co / "C.json.gz"), infos[False]))
    report = load(cp)
    assert report["status"] == "PASS"
    stages = [load(args.output / name / args.reference_name / "checks.json")
              for name, _, _ in owner.STAGES] + [report]
    summary = dict(status="PASS_SPTM_IO_SOURCE_SART_VERSION", reports=stages,
        original_words=sum(row["instructions"] for row in stages),
        accesses=sum(row["accesses"] for row in stages), stop=hex(target["stop"]),
        final_directory=str(out), inherited_ADT=True, DT_publications=0,
        original_prefix_words_reexecuted=0, C_parent_producers_reexecuted=0,
        next_interface=dict(parent=str(out), case=str(ip), original=str(out / "target.json.gz"),
            independent_C=str(co / "C.json.gz")))
    save(args.output / "checks.json", summary)
    print(summary["status"], summary["original_words"], summary["accesses"], summary["stop"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--reference-name", default="C-v1")
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    try:
        run(args)
    except Exception:
        args.output.mkdir(parents=True, exist_ok=True)
        save(args.output / "failure.json", dict(traceback=traceback.format_exc(),
            saved_targets_preserved=True, parent=str(args.parent)))
        raise


if __name__ == "__main__":
    main()
