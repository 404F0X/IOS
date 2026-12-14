"""SART DT parsing on the retained reduced tree and an isolated firmware template."""
from __future__ import annotations

import argparse
from pathlib import Path
import struct

import sptm_io_owner_check as owner
from sptm_entry_tables_check import walk
from vnode_reference_check import compressed, load, save
from research.sptm_startup_memory.device_tree import project_template

io, stacks = owner.io, owner.stacks
LOOKUP, RETURN, VERSION = owner.ROOT_LOOKUP, owner.NODE_RETURN, 0x7A684
OUT = owner.OUT / "sart"
NODE = "/device-tree/arm-io/sart-ans"


def isolated_input(case, saved, template, actor):
    """Replace the ADT only in a disposable copy of the 7A604 lookup frame."""
    spans = {}
    blob, changes, nodes = project_template(template.read_bytes(), node_spans=spans)
    bounds = saved["io_defaults_input"]
    base, reserve = case["plan"]["memory_map"]["DeviceTree"]
    bank = saved["software_cpu_bank_after"]["ttbr1_el1"]
    reader = stacks.init.cpu.backing(case, saved)
    try:
        wrapper = bounds["wrapper"]
        frame = saved["frame"] if actor == "original" else saved["final_state"]
        assert frame["x"][0] == wrapper
        wrapper_pa, _ = walk(reader, bank, wrapper)
        tree, capacity = struct.unpack("<QQ", reader.read(wrapper_pa, 16))
        assert tree == bounds["tree"] and len(blob) <= capacity <= reserve
        assert tree % 0x4000 == 0
        for offset in range(0, len(blob), 0x4000):
            pa, _ = walk(reader, bank, tree + offset)
            assert pa == base + offset
            reader.write(pa, blob[offset:offset + 0x4000])
        info = dict(actor=actor, template=str(template), tree=tree, wrapper=wrapper,
                    bytes=len(blob), extent=capacity, cleared_length_markers=len(changes),
                    node=tree + spans[NODE][0], arm_io=tree + spans["/device-tree/arm-io"][0],
                    version=int.from_bytes(nodes[NODE]["sart-version"], "little"),
                    isolated_at_7A604=True, native_boot_admission=False)
        return dict(saved, overlays=reader.state()["overlays"], isolated_template=info)
    finally:
        reader.close()


def execute(case, parent, out, co, start, end, own, template):
    dest = co / "C.json.gz" if own else out / "target.json.gz"
    if dest.exists():
        return load(dest)
    prior = "C-v1" if start == LOOKUP or end == io.DIAG else co.name
    saved = load(parent / (f"{prior}/C.json.gz" if own else "target.json.gz"))
    pc = saved["result"]["stop"] if own else saved["stop"]
    assert pc == io.f.base(case) + start
    if start == LOOKUP:
        saved = isolated_input(case, saved, template, "C" if own else "original")
        save(dest.parent / "template-input.json", saved["isolated_template"])
    step = (io.reference(case, saved, start, end, co) if own else
            io.original(case, saved, start, end))
    data = io.carry(saved, step, True)
    if "isolated_template" in saved:
        data.update(actual_main=False, isolated_template=saved["isolated_template"],
                    isolated_lookup_only=True)
    compressed(dest, data)
    print(dest.parent.name, "C" if own else "original", len(step["accesses"]),
          hex(step["result"]["stop"] if own else step["stop"]), flush=True)
    return data


def check(case, t, c, start, end):
    assert not c["errors"], c["errors"][:2]
    report = stacks.init.cpu.compare_state(t, c)
    assert t["post_guard"] == c["post_guard"]
    base = io.f.base(case)
    assert t["stop"] == base + end
    report.update(status="PASS", isolated_template_lookup=end != io.DIAG, SIMD_comparison=False)

    def values(offset):
        return [(a, int.from_bytes(bytes.fromhex(data), "little"))
                for _, pc, a, _, data in t["accesses"] if pc == base + offset]

    if end == io.DIAG:
        p = c["result"]["pending"]
        assert p["pc"] == base + 0x7A790 and p["target"] == base + io.DIAG
        assert p["arguments"][0] == t["frame"]["x"][0] == base + 0x80EA
        assert [v for _, v in values(0x7A780)] == [0xFFFFFFFF, base + 0x80DA]
        report.update(outcome="missing arm-io/sart-ans", diagnostic_pending=True)
        return report

    info = t["isolated_template"]
    assert info == dict(c["isolated_template"], actor="original")
    assert t["frame"]["x"][0] == 1
    if start == LOOKUP:
        sp = t["frame"]["sp"]
        assert values(0x723C0) == [(sp + 0x30, info["arm_io"])]
        stores = [int.from_bytes(bytes.fromhex(data), "little")
                  for op, _, va, _, data in t["accesses"] if op == "w" and va == sp + 0x38]
        assert stores[-1] == info["node"]
        report.update(outcome="template node found", node=hex(info["node"]))
    else:
        assert values(0x7A640)[0][1] == info["node"]
        assert values(0x7A668)[0][1] == 4
        assert values(0x7A678)[0][1] == info["version"] == 3
        record = values(0x7A67C)[0][1]
        assert values(0x7A680) == [(record + 0x114, info["version"])]
        report.update(outcome="template sart-version published", version=info["version"],
                      record=hex(record))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=owner.OUT)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--template", type=Path, default=io.TEMPLATE)
    parser.add_argument("--reference-name", default="C-v1")
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    for name, parent, start, end in (
        ("missing", args.parent / "find-node", RETURN, io.DIAG),
        ("template", args.parent / "first-record", LOOKUP, RETURN),
        ("version", args.output / "template", RETURN, VERSION),
    ):
        out = args.output / name
        co = out / args.reference_name
        co.mkdir(parents=True, exist_ok=True)
        if (co / "checks.json").exists():
            continue
        case = load(parent / "input.json.gz")
        if start == LOOKUP:
            case["helper_ranges"] += [[LOOKUP, RETURN], [0x722F4, 0x72440]]
        if start == RETURN:
            case["helper_ranges"] += [[RETURN, VERSION], [0x7A778, 0x7A794]]
        case.update(context_scope="SART " + name, isolated_template_lookup=end != io.DIAG)
        if not (out / "input.json.gz").exists():
            compressed(out / "input.json.gz", case)
        assert case == load(out / "input.json.gz")
        target = execute(case, parent, out, co, start, end, False, args.template)
        if args.targets_only:
            continue
        own = execute(case, parent, out, co, start, end, True, args.template)
        report = check(case, target, own, start, end)
        save(co / "checks.json", report)
        print("matched", name, report["instructions"], report["outcome"], flush=True)


if __name__ == "__main__":
    main()
