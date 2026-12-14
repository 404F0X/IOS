"""Publish J717AP chosen/lock-regs before the first DT initialization."""
from __future__ import annotations

import argparse
from pathlib import Path
import struct
from unittest.mock import patch

import sptm_io_source_tree_check as tree
from sptm_io_defaults_input import _tree
from vnode_reference_check import compressed, load, save

physical = tree.physical
CHOSEN = "/device-tree/chosen"
LOCK = CHOSEN + "/lock-regs"
OUT = tree.Q / "sptm-boot-region-transition-live/lock-regs-tree"


def parse(raw, template=False):
    end, nodes, spans, markers = _tree(
        lambda offset, count: raw[offset:offset + count], len(raw), template=template)
    if end != len(raw):
        raise ValueError("unexpected bytes after the ADT root")
    return nodes, spans, markers


def fixture(prior, template):
    case = load(prior / "input.json.gz")
    source = template.read_bytes()
    nodes, spans, markers = parse(source, template=True)
    start, end = spans[LOCK]
    assert not any(start <= marker["offset"] < end for marker in markers)
    paths = [LOCK, LOCK + "/amcc"] + [LOCK + "/amcc/amcc-ctrr-" + x for x in "abcd"]
    assert set(paths) == {p for p in nodes if p == LOCK or p.startswith(LOCK + "/")}
    assert all(set(nodes[p]) == {"name", "AAPL,phandle"} for p in paths)
    subtree = source[start:end]
    raw = bytes.fromhex(case["publication"]["tree_raw"])
    old, positions, _ = parse(raw)
    assert LOCK not in old
    chosen, insertion = positions[CHOSEN]
    count = struct.unpack_from("<I", raw, chosen + 4)[0]
    revised = bytearray(raw[:insertion] + subtree + raw[insertion:])
    struct.pack_into("<I", revised, chosen + 4, count + 1)
    current, _, _ = parse(revised)
    assert current == {**old, **{p: nodes[p] for p in paths}}
    case["publication"]["tree_raw"] = revised.hex()
    return case, subtree, dict(template=str(template), source_span=[start, end],
        subtree_bytes=len(subtree), paths=paths, raw_bytes_before=len(raw),
        raw_bytes_after=len(revised), inserted_at=insertion, chosen_children_before=count,
        chosen_children_after=count + 1, native_boot_admission=False)


def check_copy(case, copy_state):
    layout = case["publication"]["adt_layout"]
    lo = layout["address"]
    hi = lo + layout["capacity"]
    for event in copy_state["translated_accesses"]:
        assert event["PA"] + event["bytes"] <= lo or event["PA"] >= hi, event
    assert len(copy_state["translated_accesses"]) == len(copy_state["accesses"]) > 0


def original(case, prior, out):
    _, parent, source = physical.predecessor(physical.fixture(), out)
    copied = load(prior / "copy-target.json.gz")
    assert copied["stop"] == physical.fixups.base(case) + 0x72924
    check_copy(case, copied)
    parent = physical.top.after(parent, copied)
    reader = physical.dt.LoaderBacking(case["plan"])
    try:
        for block in parent["overlays"]:
            reader.write(block["address"], bytes.fromhex(block["data"]))
        receipt = physical.publish_tree(dict(reader=reader, prepublication=source),
                                        case, "original", out)
        copied["overlays"] = reader.state()["overlays"]
        parent["overlays"] = copied["overlays"]
    finally:
        reader.close()
    previous = load(prior / "analysis-tree-original.json")
    assert receipt["raw_map_controls"] == previous["raw_map_controls"]
    assert receipt["producer"] == previous["producer"]
    save(out / "analysis-tree-original.json", receipt)
    compressed(out / "copy-target.json.gz", copied)
    # Bind the original runner's backend controls to this physical predecessor.
    class PhysicalSource:
        @staticmethod
        def getsource(fn):
            text = tree.inspect.getsource(fn)
            if fn is physical.fixups.original:
                marker = "pp=load(Q/'sptm-entry-pauth/cold-source-ready-target.json.gz')['frame']"
                assert marker in text
                text = text.replace(marker, "pp=parent['entry_backend_frame']")
            return text

    with patch.object(physical.dt, "inspect", PhysicalSource):
        return physical.dt.original(case, parent, out)


def published(case, state, receipt, subtree):
    attributes = tree.publication_attributes(case, state, receipt)
    reader = physical.dt.LoaderBacking(case["plan"])
    try:
        for block in state["overlays"]:
            reader.write(block["address"], bytes.fromhex(block["data"]))
        raw = reader.read(attributes["address"], attributes["bytes"])
    finally:
        reader.close()
    nodes, spans, _ = parse(raw)
    start, end = spans[LOCK]
    assert raw[start:end] == subtree
    assert struct.unpack("<QQ", nodes[CHOSEN + "/memory-map"]["BootArgs"]) == tuple(
        receipt["raw_map_controls"]["BootArgs"])
    attributes["published_lock_regs_span"] = [start, end]
    return attributes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior", type=Path, default=tree.OUT)
    parser.add_argument("--template", type=Path, default=tree.TEMPLATE)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    prior, out = args.prior.resolve(), args.output.resolve()
    assert load(prior / "checks.json")["status"] == "PASS_SPTM_IO_SOURCE_TREE_COPY_DT"
    case, subtree, provenance = fixture(prior, args.template)
    out.mkdir(parents=True, exist_ok=True)
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert load(out / "input.json.gz") == case
    save(out / "lock-regs-source.json", provenance)
    path = out / "DT-target.json.gz"
    if not path.exists():
        compressed(path, original(case, prior, out))
    target = load(path)
    receipt = load(out / "analysis-tree-original.json")
    attrs = published(case, target, receipt, subtree)
    save(out / "published-properties-original.json", attrs)
    print(dict(words=target["instructions"], stop=hex(target["stop"]), bytes=attrs["bytes"],
               lock_regs=attrs["published_lock_regs_span"]), flush=True)
    if args.targets_only:
        return
    import sptm_io_lock_regs_resume as resume
    co = out / "C-v1"
    co.mkdir(exist_ok=True)
    path = co / "reference.json.gz"
    if not path.exists():
        compressed(path, resume.reference(case, prior, co))
    saved = load(path)
    copied = saved["continuation"]["continuation"]
    check_copy(case, copied)
    assert copied["copy_source"] == receipt
    own = copied["continuation"]
    assert published(case, own, copied["copy_source"], subtree) == attrs
    checks = physical.dt.compare(case, target, saved, co)
    assert not checks["errors"], checks["errors"]
    checks.update(status="PASS_LOCK_REGS_SOURCE_DT", source=provenance,
                  published_properties=attrs, prior=str(prior), native_boot_admission=False,
                  reused_physical_and_copy_words=32234 + 245, old_guest_words_reexecuted=0)
    save(out / "checks.json", checks)
    save(co / "checks.json", checks)
    print(checks["status"], checks["all_ordered_accesses"], checks["phase"])


if __name__ == "__main__":
    main()
