"""896A8 input adapter: append SART and optional ANS/SGX before CPU/defaults.

prepare mutates only case.publication. branch reconstructs one actor's own
retained RAM and producer, checks that actor's existing serializer, then
publishes two child counts and the tail. Neither API executes guest code.
"""
from __future__ import annotations

import argparse
import copy
from pathlib import Path
import struct

import sptm_entry_slot_cpu_check as cpu_lookup
from sptm_io_defaults_input import _tree
from research.sptm_startup_memory.device_tree import project_template
from vnode_reference_check import compressed, load, save

Q = cpu_lookup.Q
OUT = Q / "sptm-entry-slot-cpu/io-boot-tree/inputs"
ROOT = "/device-tree"
ARM = ROOT + "/arm-io"
SART = ARM + "/sart-ans"
CPUS = ROOT + "/cpus"
DEFAULTS = ROOT + "/defaults"
ANS = ARM + "/ans"
SGX = ARM + "/sgx"


def _parse(raw):
    end, nodes, spans, changes = _tree(lambda offset, count: raw[offset:offset + count], len(raw))
    if end != len(raw) or changes:
        raise ValueError("runtime ADT has trailing bytes or unresolved length flags")
    return nodes, spans


def prepare(case, template, *, include_ans=False, include_sgx=False):
    """Append source subtrees before /cpus exists; retain original topology ABI."""
    template = Path(template)
    original = bytes.fromhex(case["publication"]["tree_raw"])
    old_nodes, old_spans = _parse(original)
    if ROOT not in old_nodes or ARM not in old_nodes or old_spans[ARM][1] != len(original):
        raise ValueError("expected an analysis root ending in arm-io")
    excluded = (SART, CPUS, DEFAULTS, ANS) + ((SGX,) if include_sgx else ())
    if any(path in old_nodes for path in excluded):
        raise ValueError("prepare requires the pre-cpus/pre-defaults input tree")
    spans = {}
    template_raw = template.read_bytes()
    projected, changes, nodes = project_template(template_raw, node_spans=spans)
    sart_lo, sart_hi = spans[SART]
    defaults_lo, defaults_hi = spans[DEFAULTS]
    sart = projected[sart_lo:sart_hi]
    defaults = projected[defaults_lo:defaults_hi]
    arm_paths = [SART, ANS] if include_ans else [SART]
    ans = projected[slice(*spans[ANS])] if include_ans else b""
    sgx = b""
    if include_sgx:
        arm_paths.append(SGX)
        sgx_lo, sgx_hi = spans[SGX]
        sgx = projected[sgx_lo:sgx_hi]
        if (len(sgx) != 1264 or struct.unpack_from("<II", sgx) != (26, 0)
                or sgx != template_raw[sgx_lo:sgx_hi]
                or nodes[SGX]["compatible"] != b"gpu,t8132\0"):
            raise ValueError("expected the fixed J717AP 1264-byte static sgx subtree")
        runtime_names = {prefix + suffix for prefix in (
            "gfx-shared-region-", "gfx-shared-l2-region-", "gpu-region-",
            "gfx-handoff-", "gfx-data-", "gfx1-data-") for suffix in ("base", "size")}
        if runtime_names.intersection(nodes[SGX]):
            raise ValueError("expected firmware static SGX without runtime region properties")
        properties = {}
        offset = sgx_lo + 8
        for _ in range(26):
            key = template_raw[offset:offset + 32].split(b"\0", 1)[0].decode()
            length = struct.unpack_from("<I", template_raw, offset + 32)[0]
            size = length & 0x7FFFFFFF
            value = template_raw[offset + 36:offset + 36 + size]
            assert value == nodes[SGX][key]
            properties[key] = dict(header_offset=offset, data_offset=offset + 36,
                                   declared_length=length, bytes=size, data=value.hex())
            offset = (offset + 36 + size + 3) & ~3
        assert offset == sgx_hi
        sgx_source = dict(source_file=str(template), source_span=[sgx_lo, sgx_hi],
            source_path=SGX, bytes=len(sgx), property_count=26, child_count=0,
            properties=properties, payload_copied_unchanged=True,
            runtime_region_properties=[])
    arm_delta = len(arm_paths)
    if len(sart) != 284 or int.from_bytes(nodes[SART]["sart-version"], "little") != 3:
        raise ValueError("expected the fixed J717AP 284-byte version3 sart-ans subtree")
    ranges = nodes[DEFAULTS]["pmap-io-ranges"]
    if not ranges or len(ranges) % 24:
        raise ValueError("defaults must carry complete pmap-io-ranges records")

    # Perform validation on a private case before exposing its publication.
    own = copy.deepcopy(case)
    arm_start = old_spans[ARM][0]
    arm_count = struct.unpack_from("<I", original, arm_start + 4)[0]
    root_count = struct.unpack_from("<I", original, 4)[0]
    raw = bytearray(original)
    struct.pack_into("<I", raw, arm_start + 4, arm_count + arm_delta)
    raw.extend(sart)
    raw.extend(ans)
    raw.extend(sgx)
    own["publication"]["tree_raw"] = raw.hex()
    info = cpu_lookup.topology(own, template)
    raw = bytearray.fromhex(own["publication"]["tree_raw"])
    struct.pack_into("<I", raw, 4, struct.unpack_from("<I", raw, 4)[0] + 1)
    raw.extend(defaults)
    new_nodes, new_spans = _parse(raw)
    assert struct.unpack_from("<I", raw, 4)[0] == root_count + 2
    assert new_nodes[SART] == nodes[SART] and new_nodes[DEFAULTS] == nodes[DEFAULTS]
    if include_ans:
        assert new_nodes[ANS] == nodes[ANS]
        assert all(new_nodes[path] == props for path, props in nodes.items()
                   if path.startswith(ANS + "/"))
    if include_sgx:
        assert new_nodes[SGX] == nodes[SGX]
        assert raw[slice(*new_spans[SGX])] == sgx
    assert all(new_nodes[name] == props and new_spans[name][0] == old_spans[name][0]
               for name, props in old_nodes.items())
    expected_prefix = bytearray(original)
    struct.pack_into("<I", expected_prefix, 4, root_count + 2)
    struct.pack_into("<I", expected_prefix, arm_start + 4, arm_count + arm_delta)
    assert raw[:len(original)] == expected_prefix
    own["publication"].update(tree_raw=raw.hex(),
        tree_origin="analysis tree plus original J717AP sart-ans, cpus and defaults before second DT init")
    if include_ans:
        own["publication"]["tree_origin"] = (
            "analysis tree plus original J717AP sart-ans, ans, cpus and defaults before second DT init")
    if include_sgx:
        own["publication"]["tree_origin"] = (
            "analysis tree plus original J717AP " +
            ("sart-ans, ans, sgx" if include_ans else "sart-ans, sgx") +
            ", cpus and defaults before second DT init")
    info.update(branch="explicit SART/cpus/defaults input at 896A8 before second DT initialization",
        template=str(template), sart_path=SART, sart_span=[sart_lo, sart_hi], sart_bytes=len(sart),
        sart_version=3, defaults_path=DEFAULTS, defaults_span=[defaults_lo, defaults_hi],
        defaults_bytes=len(defaults), pmap_io_ranges_bytes=len(ranges),
        pmap_io_ranges_rows=len(ranges) // 24,
        raw_tree_bytes_before=len(original), raw_tree_bytes_after=len(raw),
        tail_bytes=len(raw) - len(original), original_arm_io_offset=arm_start,
        root_children_before=root_count, root_children_after=root_count + 2,
        arm_io_children_before=arm_count, arm_io_children_after=arm_count + arm_delta,
        arm_io_child_delta=arm_delta, include_ans=include_ans,
        ans_path=ANS if include_ans else None,
        ans_span=list(spans[ANS]) if include_ans else None, ans_bytes=len(ans),
        appended_order=[*arm_paths, CPUS, DEFAULTS],
        property_length_projection=[row for row in changes if any(
            lo <= row["offset"] < hi for lo, hi in (
                spans[path] for path in [*arm_paths, CPUS, DEFAULTS]))],
        input_only=True, guest_words_executed=0)
    if include_ans:
        info["branch"] = "explicit SART/ANS/cpus/defaults input at 896A8 before second DT initialization"
    if include_sgx:
        info.update(include_sgx=True, sgx_path=SGX, sgx_span=[sgx_lo, sgx_hi],
                    sgx_bytes=len(sgx), static_sgx=sgx_source)
        info["branch"] = ("explicit SART/" + ("ANS/" if include_ans else "") +
                          "SGX/cpus/defaults input at 896A8 before second DT initialization")
    case["publication"] = own["publication"]
    return info


def branch(case, out, info, original, *, source_root=None, predecessor_root=None):
    """Return one actor's 896A8 RAM branch; retain all earlier node addresses."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    copy_root = Path(source_root) if source_root is not None else Q / "sptm-entry-slot-copy"
    parent = Path(predecessor_root) if predecessor_root is not None else cpu_lookup.SOURCE
    if original:
        producer_path = copy_root / "analysis-tree-original.json"
        predecessor_path = parent / "target.json.gz"
        first_publication = load(producer_path)
        producer = first_publication["producer"]
        publication_actor, actor = "original", "original"
    else:
        producer_path = copy_root / "C-v1/reference.json.gz"
        predecessor_path = parent / "C-v1/C.json.gz"
        source = load(producer_path)
        producer = source["prepublication"]["producer"]
        first_publication = source["continuation"]["continuation"]["copy_source"]
        assert first_publication["producer"] == producer
        publication_actor, actor = "independent", "C"
    saved = load(predecessor_path)
    writes = []
    reader = cpu_lookup.backing(case, saved)
    try:
        def receive(address, data):
            data = bytes(data)
            writes.append((address, data))
            reader.write(address, data)
        publication = cpu_lookup.slot.publish_tree(reader, receive, case,
                                                  publication_actor, out, producer)
    finally:
        reader.close()
    ((address, emitted),) = writes
    old_size = first_publication["adt_bytes"]
    arm_delta = info.get("arm_io_child_delta", 1)
    prepared = bytes.fromhex(case["publication"]["tree_raw"])
    tail = prepared[info["raw_tree_bytes_before"]:]
    if len(tail) != info["tail_bytes"] or emitted[old_size:] != tail:
        raise ValueError("actor serializer changed the admitted subtree tail")
    if len(emitted) != old_size + len(tail):
        raise ValueError("actor serializer changed the preexisting tree extent")

    slot, reserve = case["plan"]["memory_map"]["DeviceTree"]
    declaration, = [row for row in case["plan"]["rows"] if row["name"] == "DeviceTree"]
    layout = case["publication"]["adt_layout"]
    if not (slot == declaration["base"] == producer["ADT_address"] == address == layout["address"]
            and 0 < reserve <= declaration["allocation"]
            and len(emitted) <= layout["capacity"] <= reserve):
        raise ValueError("boot-tree delta exceeds its original DeviceTree reservation")

    reader = cpu_lookup.backing(case, saved)
    try:
        live = reader.read(address, old_size)
        before_nodes, before_spans = _parse(live)
        excluded = (SART, CPUS, DEFAULTS, ANS) + ((SGX,) if info.get("include_sgx") else ())
        if before_spans[ARM][1] != old_size or any(
                path in before_nodes for path in excluded):
            raise ValueError("retained predecessor is not the pre-cpus arm-io-tail tree")
        arm_start = before_spans[ARM][0]
        root_count = struct.unpack_from("<I", live, 4)[0]
        arm_count = struct.unpack_from("<I", live, arm_start + 4)[0]
        emitted_nodes, emitted_spans = _parse(emitted)
        if (root_count != info["root_children_before"] or arm_count != info["arm_io_children_before"]
                or emitted_spans[ARM][0] != arm_start
                or struct.unpack_from("<I", emitted, 4)[0] != root_count + 2
                or struct.unpack_from("<I", emitted, arm_start + 4)[0] != arm_count + arm_delta):
            raise ValueError("actor serializer moved arm-io or changed its child-count contract")
        expected = bytearray(live + tail)
        struct.pack_into("<I", expected, 4, root_count + 2)
        struct.pack_into("<I", expected, arm_start + 4, arm_count + arm_delta)
        after_nodes, after_spans = _parse(expected)
        assert all(after_nodes[name] == props and after_spans[name][0] == before_spans[name][0]
                   for name, props in before_nodes.items())
        assert all(after_nodes[name] == emitted_nodes[name]
                   for name in after_nodes if name not in before_nodes)
        delta = [(4, emitted[4:8], "root nChildren +2"),
                 (arm_start + 4, emitted[arm_start + 4:arm_start + 8],
                  "arm-io nChildren +" + str(arm_delta)),
                 (old_size, tail, "append original subtrees: " + ", ".join(info["appended_order"]))]
        for offset, data, _ in delta:
            if not slot <= address + offset < address + offset + len(data) <= slot + reserve:
                raise ValueError("delta transport leaves original physical DeviceTree reserve")
        for offset, data, _ in delta:
            reader.write(address + offset, data)
        assert reader.read(address, len(expected)) == expected
        receipt = dict(actor=actor, branch=info["branch"],
            predecessor=str(predecessor_path), producer=str(producer_path),
            address=address, before=old_size, after=len(expected),
            original_reserve=[slot, slot + reserve],
            delta_offsets=[offset for offset, _, _ in delta],
            writes=[dict(address=address + offset, bytes=len(data), role=role)
                    for offset, data, role in delta],
            root_children_before=root_count, root_children_after=root_count + 2,
            arm_io_children_before=arm_count, arm_io_children_after=arm_count + arm_delta,
            prior_node_offsets={name: before_spans[name][0] for name in before_nodes},
            new_node_offsets={name: span[0] for name, span in after_spans.items()
                              if name not in before_nodes},
            full_actor_serializer_validated=True,
            serializer_bytes=publication["adt_bytes"],
            old_bytes_preserved_except_two_child_counts=True,
            old_entropy_and_properties_preserved=True,
            original_node_starts_preserved=True, prior_other_RAM_preserved=True,
            CPU_and_architecture_preserved=True, source_actor_RAM_only=True,
            guest_words_executed=0, native_boot_admission=False)
        if info.get("include_sgx"):
            receipt.update(include_sgx=True, sgx_bytes=info["sgx_bytes"],
                           static_sgx=copy.deepcopy(info["static_sgx"]))
        result = copy.deepcopy(saved)
        result["overlays"] = reader.state()["overlays"]
        result["tree_input"] = dict(receipt, actor=publication_actor)
        result["boot_tree_input"] = receipt
        save(out / "boot-tree-input.json", receipt)
        return result
    finally:
        reader.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--include-ans", action="store_true")
    parser.add_argument("--include-sgx", action="store_true",
                        help="append only the original static J717AP SGX node")
    parser.add_argument("--template", type=Path,
                        default=Path("../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload"))
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    case = load(cpu_lookup.SOURCE / "dt/input.json.gz")
    info = prepare(case, args.template, include_ans=args.include_ans, include_sgx=args.include_sgx)
    case["context_scope"] = info["branch"]
    compressed(out / "input.json.gz", case)
    save(out / "topology.json", info)
    receipts = []
    for original, actor, filename in ((True, "original", "target.json.gz"),
                                      (False, "C", "C.json.gz")):
        folder = out / actor
        result = branch(case, folder, info, original)
        compressed(folder / filename, result)
        receipts.append(result["boot_tree_input"])
    assert cpu_lookup.prior.memory_runs(load(out / "original/target.json.gz")["overlays"]) == \
           cpu_lookup.prior.memory_runs(load(out / "C/C.json.gz")["overlays"])
    checks = dict(status="PASS_SPTM_IO_BOOT_TREE_INPUT", actors=receipts,
                  cpus=len(info["cpus"]), pmap_io_ranges_rows=info["pmap_io_ranges_rows"],
                  sart_bytes=info["sart_bytes"], tail_bytes=info["tail_bytes"],
                  two_own_serializers=True, all_physical_RAM_equal=True,
                  old_guest_words_executed=0, native_boot_admission=False)
    save(out / "checks.json", checks)
    print(dict(status=checks["status"], output=str(out),
               old_bytes=receipts[0]["before"], new_bytes=receipts[0]["after"],
               tail_bytes=info["tail_bytes"], cpus=checks["cpus"],
               pmap_io_ranges_rows=checks["pmap_io_ranges_rows"]))


if __name__ == "__main__":
    main()
