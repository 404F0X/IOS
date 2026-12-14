"""Publish five original J717AP bus attributes before the first DT consumer.

Only the analysis publication's edits change. Original physical-entry/full438
checkpoints remain the predecessor of the new73670..73698 original suffix;
the C path independently produces its source, physical CPU, copy and DT state.
"""
from __future__ import annotations

import argparse
import copy
import inspect
from pathlib import Path
import struct

import sptm_entry_slot_copy_check as physical
from research.sptm_startup_memory.device_tree import project_template
from sptm_io_defaults_input import _tree
from vnode_reference_check import compressed, load, save

Q = physical.Q
HERE = Path(__file__).resolve().parent
OUT = Q / "sptm-entry-slot-cpu/io-source-tree"
TEMPLATE = HERE.parents[2] / "recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload"
ATTRIBUTES = (("/", "#address-cells"), ("/", "#size-cells"),
              ("/arm-io", "#address-cells"), ("/arm-io", "#size-cells"),
              ("/arm-io", "ranges"))


def declarations(template=TEMPLATE):
    """Copy only exact property payloads; retain byte offsets in the raw file."""
    template = Path(template)
    raw = template.read_bytes()
    _, changes, nodes = project_template(raw)
    locations = {}

    def node(offset, parent):
        count, children = struct.unpack_from("<II", raw, offset)
        offset += 8
        props = {}
        for _ in range(count):
            key = raw[offset:offset + 32].split(b"\0", 1)[0].decode()
            length = struct.unpack_from("<I", raw, offset + 32)[0]
            size = length & 0x7FFFFFFF
            props[key] = (offset + 36, size, length)
            offset = (offset + 36 + size + 3) & ~3
        name_offset, size, _ = props["name"]
        name = raw[name_offset:name_offset + size].split(b"\0", 1)[0].decode()
        path = parent + "/" + name
        locations[path] = props
        for _ in range(children):
            offset = node(offset, path)
        return offset

    assert node(0, "") == len(raw)
    edits, receipt = [], []
    for path, key in ATTRIBUTES:
        source_path = "/device-tree" + (path if path != "/" else "")
        offset, size, length = locations[source_path][key]
        value = nodes[source_path][key]
        assert raw[offset:offset + size] == value
        edits.append(dict(path=path, key=key, data=value.hex()))
        receipt.append(dict(path=path, key=key, source_path=source_path,
            source_file=str(template), file_offset=offset, bytes=size, data=value.hex(),
            declared_length=length, payload_copied_unchanged=True))
    return edits, dict(template=str(template), template_bytes=len(raw), attributes=receipt,
        property_payloads_changed=0, source_length_markers=len(changes),
        publication="analysis tree at73670 before first72924",
        source_pair_and_capacity_and_other_edits_preserved=True,
        native_boot_admission=False)


def fixture(template=TEMPLATE):
    case = physical.fixture()
    old = copy.deepcopy(case)
    edits, _ = declarations(template)
    raw = bytes.fromhex(case["publication"]["tree_raw"])
    end, nodes, _, _ = _tree(lambda offset, count: raw[offset:offset + count], len(raw))
    assert end == len(raw)
    for edit in edits:
        node = "/device-tree" + (edit["path"] if edit["path"] != "/" else "")
        if edit["key"] in nodes[node] or any(
                item["path"] == edit["path"] and item["key"] == edit["key"]
                for item in case["publication"]["edits"]):
            raise ValueError("expected a missing source-tree property: " + str((edit["path"], edit["key"])))
    case["publication"]["edits"].extend(edits)
    # The five additions are the entire input change.
    proof = copy.deepcopy(case)
    del proof["publication"]["edits"][-len(edits):]
    assert proof == old
    return case


def targets(case, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    # The changed analysis tree has not been published during this prefix.
    stages, parent, source = physical.predecessor(physical.fixture(), out)
    reader = physical.dt.LoaderBacking(case["plan"])
    try:
        for block in parent["overlays"]:
            reader.write(block["address"], bytes.fromhex(block["data"]))
        receipt = physical.publish_tree(dict(reader=reader, prepublication=source),
                                        case, "original", out)
        parent["overlays"] = reader.state()["overlays"]
    finally:
        reader.close()
    save(out / "analysis-tree-original.json", receipt)

    # Preserve the original physical recipient's SCR/HCR provenance exactly
    # as the physical copy runner does, without changing the shared helper.
    real_inspect = inspect

    class OwnInspect:
        @staticmethod
        def getsource(fn):
            text = real_inspect.getsource(fn)
            if fn is physical.fixups.original:
                marker = "pp=load(Q/'sptm-entry-pauth/cold-source-ready-target.json.gz')['frame']"
                assert marker in text
                text = text.replace(marker, "pp=parent['entry_backend_frame']")
            return text

    previous = physical.boot.inspect, physical.dt.inspect
    try:
        physical.boot.inspect = OwnInspect
        physical.dt.inspect = OwnInspect
        path = out / "copy-target.json.gz"
        if not path.exists():
            compressed(path, physical.boot.original(case, parent, out))
        copied = load(path)
        assert copied["stop"] == physical.fixups.base(case) + 0x72924
        path = out / "DT-target.json.gz"
        if not path.exists():
            compressed(path, physical.dt.original(case, physical.top.after(parent, copied), out))
        initialized = load(path)
    finally:
        physical.boot.inspect, physical.dt.inspect = previous
    assert copied["initial_frame"]["x"] == parent["frame"]["x"]
    assert copied["initial_frame"]["x"][1] == receipt["copy_va"]
    assert not initialized["status"] and initialized["stop"] == physical.fixups.base(case) + 0x73698
    return stages, copied, initialized, receipt


def publication_attributes(case, target, source):
    """Inspect the published actor's physical bytes at the first DT return."""
    reader = physical.dt.LoaderBacking(case["plan"])
    try:
        for block in target["overlays"]:
            reader.write(block["address"], bytes.fromhex(block["data"]))
        address = source["producer"]["ADT_address"]
        raw = reader.read(address, source["adt_bytes"])
        end, nodes, spans, _ = _tree(lambda offset, count: raw[offset:offset + count], len(raw))
        assert end == len(raw)
        values = []
        for edit in case["publication"]["edits"][-len(ATTRIBUTES):]:
            path = "/device-tree" + (edit["path"] if edit["path"] != "/" else "")
            value = nodes[path][edit["key"]]
            assert value.hex() == edit["data"]
            values.append(dict(path=edit["path"], key=edit["key"], bytes=len(value), data=value.hex()))
        return dict(address=address, bytes=len(raw), attributes=values,
                    node_offsets={path: span[0] for path, span in spans.items()})
    finally:
        reader.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--template", type=Path, default=TEMPLATE)
    parser.add_argument("--reference-name", default="C-v1")
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    case = fixture(args.template)
    _, sources = declarations(args.template)
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert load(out / "input.json.gz") == case, "changed input requires a new output root"
    save(out / "source-properties.json", sources)
    if not (out / "experiment.json").exists():
        save(out / "experiment.json", dict(
            hypothesis="five original J717AP bus attributes are published before the first DT consumer",
            expected="new73670..73698 original/C suffix matches all accesses, RAM, PAuth and defined CPU; source pair/capacity/other edits unchanged",
            input_delta="only five publication.edits additions", old_guest_prefix_words_executed=0,
            C_uses_own_producer_and_CPU=True, native_boot_admission=False))
    stages, copied, initialized, receipt = targets(case, out)
    attributes = publication_attributes(case, initialized, receipt)
    save(out / "published-properties-original.json", attributes)
    print(dict(copy_words=copied["instructions"], DT_words=initialized["instructions"],
               stop=hex(initialized["stop"]), tree_bytes=attributes["bytes"]), flush=True)
    if args.targets_only:
        return
    co = out / args.reference_name
    co.mkdir(exist_ok=True)
    path = co / "reference.json.gz"
    if not path.exists():
        compressed(path, physical.reference(case, stages, co))
    own = load(path)
    checks = physical.compare(case, stages, copied, initialized, receipt, own, co)
    assert not checks["errors"], checks["errors"]
    checks.update(status="PASS_SPTM_IO_SOURCE_TREE_COPY_DT", source_properties=sources,
                  published_properties=attributes, publication_before_first_DT=True,
                  input_change_count=5, unchanged_original_prefix_words=32234)
    save(co / "checks.json", checks)
    save(out / "checks.json", checks)
    print(dict(status=checks["status"], stop=checks["final_stop"],
               new_original_words=checks["new_original_words"], output=str(out)), flush=True)


if __name__ == "__main__":
    main()
