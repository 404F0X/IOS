"""Explicit 8A004 software input branch: append the raw J717AP /defaults.

Only the root child count and the appended subtree bytes are published. The
current actor's physical RAM and produced translation tables locate its tree;
the DeviceTree loader reservation bounds the delta. No CPU or wrapper field
is changed. Existing tree bytes, including consumed entropy, retain ownership.
"""
from __future__ import annotations

import copy
from pathlib import Path
import struct

from sptm_entry_tables_check import walk
from sptm_loader_backing import LoaderBacking, Unbacked

MASK64 = (1 << 64) - 1
GRANULE = 0x4000


def _tree(read, size, *, template=False):
    """Read one serialized ADT, stopping at its actual end, not its capacity."""
    nodes, spans, changes = {}, {}, []

    def get(offset, count):
        if offset < 0 or count < 0 or offset + count > size:
            raise ValueError("ADT record exceeds its declared extent")
        return read(offset, count)

    def node(offset, parent):
        start = offset
        properties, children = struct.unpack("<II", get(offset, 8))
        offset += 8
        props = {}
        for _ in range(properties):
            header = get(offset, 36)
            name = header[:32].split(b"\0", 1)[0].decode()
            length = struct.unpack_from("<I", header, 32)[0]
            if length & 0x80000000:
                if not template:
                    raise ValueError("runtime ADT still has a property-length bit31 marker")
                changes.append(dict(offset=offset + 32, property=name,
                                    before=length, after=length & 0x7FFFFFFF))
                length &= 0x7FFFFFFF
            props[name] = get(offset + 36, length)
            offset = (offset + 36 + length + 3) & ~3
            if offset > size:
                raise ValueError("ADT property padding exceeds its declared extent")
        path = parent + "/" + props["name"].split(b"\0", 1)[0].decode()
        nodes[path] = props
        for _ in range(children):
            offset = node(offset, path)
        spans[path] = (start, offset)
        return offset

    end = node(0, "")
    return end, nodes, spans, changes


def project(case, saved, template, actor):
    """Return this actor's delta-only RAM branch and explicit input provenance.

    ``saved`` may be the retained 8A004 frame, or an earlier frame for offline
    preparation. Its CPU/trace/status/architecture are copied unchanged; this
    operation does not execute a guest producer or assert past DT availability.
    ``actor`` is exactly ``'original'`` or ``'C'``. Each invocation reads only
    its supplied actor's saved RAM. The caller persists the returned branch.
    A missing mapping, unknown runtime byte, or insufficient original reserve
    raises before any caller-owned object is modified.
    """
    if actor not in ("original", "C"):
        raise ValueError("actor must be 'original' or 'C'")
    template = Path(template)
    raw = template.read_bytes()
    template_end, template_nodes, spans, changes = _tree(
        lambda offset, count: raw[offset:offset + count], len(raw), template=True)
    if template_end != len(raw):
        raise ValueError("template has trailing bytes outside its ADT root")
    path = "/device-tree/defaults"
    lo, hi = spans[path]
    subtree = bytearray(raw[lo:hi])
    projected = [change for change in changes if lo <= change["offset"] < hi]
    for change in projected:
        struct.pack_into("<I", subtree, change["offset"] - lo, change["after"])
    io = template_nodes[path]["pmap-io-ranges"]
    if not io or len(io) % 24:
        raise ValueError("template pmap-io-ranges must contain complete 24-byte records")

    reader = LoaderBacking(case["plan"])
    try:
        for block in saved["overlays"]:
            reader.write(block["address"], bytes.fromhex(block["data"]))
        bank = saved["software_cpu_bank_after"]
        fields = case["fields"]
        base = (case["image_load_base"] - 0x4000
                + fields["virt_base"] - fields["phys_base"]) & MASK64

        def chunks(va, size):
            if size < 0 or va < 0 or va + size > 1 << 64:
                raise ValueError("virtual span exceeds the address space")
            result = []
            while size:
                count = min(size, GRANULE - (va & (GRANULE - 1)))
                root = bank["ttbr1_el1" if va >> 63 else "ttbr0_el1"]
                physical, route = walk(reader, root, va)
                if physical is None:
                    raise Unbacked(va, count, "current actor's produced root has no mapping")
                result.append(dict(virtual=va, physical=physical, bytes=count, path=route))
                va += count
                size -= count
            return result

        def read_virtual(va, size):
            return b"".join(reader.read(part["physical"], part["bytes"])
                            for part in chunks(va, size))

        wrapper_global = base + 0x589A0
        wrapper = int.from_bytes(read_virtual(wrapper_global, 8), "little")
        if not wrapper:
            raise ValueError("actual DT wrapper pointer is null")
        wrapper_bytes = read_virtual(wrapper, 16)
        tree, extent = struct.unpack("<QQ", wrapper_bytes)
        if not tree or not extent:
            raise ValueError("actual DT wrapper has an empty tree extent")
        slot, slot_bytes = case["plan"]["memory_map"]["DeviceTree"]
        declaration, = [row for row in case["plan"]["rows"] if row["name"] == "DeviceTree"]
        if (declaration["base"] != slot or slot_bytes > declaration["allocation"]
                or slot_bytes <= 0):
            raise ValueError("original DeviceTree reserve declarations disagree")

        def in_slot(parts):
            for part in parts:
                if not slot <= part["physical"] < part["physical"] + part["bytes"] <= slot + slot_bytes:
                    raise ValueError("DT input delta exceeds the original physical DeviceTree reserve")

        def read_tree(offset, size):
            parts = chunks(tree + offset, size)
            in_slot(parts)
            return b"".join(reader.read(part["physical"], part["bytes"]) for part in parts)

        before, nodes, _, _ = _tree(read_tree, extent)
        if "/device-tree" not in nodes:
            raise ValueError("actual runtime root is not device-tree")
        if path in nodes:
            raise ValueError("actual runtime tree already has /defaults; refusing a duplicate branch")
        after = before + len(subtree)
        if after > extent:
            raise ValueError(f"/defaults append needs {after} bytes; unchanged wrapper permits {extent}")
        # Check every future physical transport before either delta write.
        prefix = read_tree(0, before)
        root_parts = chunks(tree + 4, 4)
        append_parts = chunks(tree + before, len(subtree))
        in_slot(root_parts + append_parts)
        children = struct.unpack_from("<I", prefix, 4)[0]
        count_bytes = struct.pack("<I", children + 1)
        writes = []
        for parts, payload, role in (
            (root_parts, count_bytes, "increment root nChildren"),
            (append_parts, bytes(subtree), "append projected original J717AP /defaults")):
            offset = 0
            for part in parts:
                data = payload[offset:offset + part["bytes"]]
                reader.write(part["physical"], data)
                writes.append(dict(part, role=role, data=data.hex()))
                offset += len(data)
            assert offset == len(payload)
        expected = prefix[:4] + count_bytes + prefix[8:] + bytes(subtree)
        assert read_tree(0, after) == expected
        assert read_virtual(wrapper_global, 8) == wrapper.to_bytes(8, "little")
        assert read_virtual(wrapper, 16) == wrapper_bytes
        end, result_nodes, _, _ = _tree(read_tree, extent)
        assert end == after and result_nodes[path] == template_nodes[path]
        assert all(result_nodes[name] == props for name, props in nodes.items())
        info = dict(actor=actor, branch="explicit software DT input delta at 8A004",
            branch_pc=base + 0x8A004, software_branch=True,
            present_at_boot=False, native_boot_admission=False, guest_words_executed=0,
            template=str(template), template_subtree=path, template_span=[lo, hi],
            template_bytes=len(raw), subtree_bytes=len(subtree),
            property_length_projection=projected,
            pmap_io_ranges_bytes=len(io), pmap_io_ranges_rows=len(io) // 24,
            pmap_io_ranges_format="little-endian <QQII>: physical, length, wimg, signature",
            wrapper_global=wrapper_global, wrapper=wrapper, tree=tree, wrapper_extent=extent,
            wrapper_pointer_unchanged=True, wrapper_length_unchanged=True,
            wrapper_global_paths=chunks(wrapper_global, 8), wrapper_paths=chunks(wrapper, 16),
            original_physical_reserve=[slot, slot + slot_bytes],
            tree_bytes_before=before, tree_bytes_after=after,
            root_children_before=children, root_children_after=children + 1,
            delta_offsets=[4, before], writes=writes,
            existing_tree_bytes_preserved_except_root_child_count=True,
            entropy_and_other_prior_tree_writes_preserved=True,
            other_RAM_and_CPU_and_architecture_preserved=True,
            source_actor_RAM_only=True)
        result = copy.deepcopy(saved)
        result["overlays"] = reader.state()["overlays"]
        result["io_defaults_input"] = copy.deepcopy(info)
        return result, info
    finally:
        reader.close()
