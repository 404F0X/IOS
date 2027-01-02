"""Explicit file-computed/unpublished BootKC entry function-ABI DT inputs.

Each actor rebuilds its own live ADT with the already checked original m1n1
codec / independent C writer. This is an input branch, not source21 main's
late publication: its RTBuddySeg gate and computed_unpublished plan remain.
"""
from __future__ import annotations

import argparse
import copy
import ctypes as C
import os
from pathlib import Path
import struct
import subprocess

import sptm_boot_entry_targets_check as entry
import sptm_adt_source_check as codec
from sptm_io_defaults_input import _tree, GRANULE
from sptm_entry_tables_check import walk

load, save, compressed = entry.load, entry.save, entry.compressed
OUT = entry.body.Q / "sptm-boot-entry-targets/new-source-abi/file-computed-inputs"
MMAP = "/device-tree/chosen/memory-map"
KEEP = ("/device-tree", "/device-tree/chosen", MMAP)


def parameters(case):
    plan = case["plan"]
    assert plan["source_commit"] == codec.s.PIN
    assert not plan["published_late_fields"] and not plan["complete"]
    assert plan["next_required_input"] == "RTBuddySeg"
    computed, image = plan["computed_unpublished"], plan["images"]["BootKC"]
    assert computed["BootKC_entry"] == [image["entry"], 0]
    assert computed["BootKC_virt"] == [0, 0]
    assert image["entry"] == 59506688
    return dict(origin="file-computed/unpublished", function_ABI=True,
        actual_main=False, main_caller_connected=False,
        file=image["path"], file_entry=image["entry"],
        source_commit=plan["source_commit"], source_gate=plan["next_required_input"],
        source_fields_published=False,
        properties={"BootKC-entry": computed["BootKC_entry"],
                    "BootKC-virt": computed["BootKC_virt"]})


def build(out):
    out.mkdir(parents=True, exist_ok=True)
    library = out / "adt_source.so"
    command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-shared", "-fPIC", str(codec.s.HERE / "sptm_adt_source.c"), "-o", str(library)]
    proc = subprocess.run(command, text=True, capture_output=True,
                          env=dict(os.environ, TMPDIR=str(out)))
    save(out / "build.json", dict(command=command, returncode=proc.returncode,
                                 stdout=proc.stdout, stderr=proc.stderr))
    assert proc.returncode == 0, proc.stderr
    lib = C.CDLL(str(library))
    lib.vm_sptm_adt_source_reference.argtypes = [C.POINTER(C.c_uint8), C.c_size_t,
        C.POINTER(codec.Edit), C.c_size_t, C.POINTER(codec.Layout), codec.Write,
        C.c_void_p, C.POINTER(codec.Result)]
    lib.vm_sptm_adt_source_reference.restype = C.c_int
    return lib


def prepare(case, saved, actor, out, lib=None):
    """Branch one retained actor; CPU/architecture and query globals stay own."""
    assert actor in ("original", "C")
    declared = parameters(case)
    reader = entry.stacks.init.cpu.backing(case, saved)
    out.mkdir(parents=True, exist_ok=True)
    try:
        bank, base = saved["software_cpu_bank_after"], entry.f.base(case)
        slot, slot_size = case["plan"]["memory_map"]["DeviceTree"]
        row, = [r for r in case["plan"]["rows"] if r["name"] == "DeviceTree"]
        assert row["base"] == slot and 0 < slot_size <= row["allocation"]

        def chunks(va, size):
            result = []
            while size:
                count = min(size, GRANULE - (va & (GRANULE - 1)))
                pa, path = walk(reader, bank["ttbr1_el1" if va >> 63 else "ttbr0_el1"], va)
                assert pa is not None, (hex(va), count)
                result.append(dict(virtual=va, physical=pa, bytes=count, path=path))
                va += count
                size -= count
            return result

        def read(va, size):
            return b"".join(reader.read(p["physical"], p["bytes"]) for p in chunks(va, size))

        wrapper_pointer = read(base + 0x589A0, 8)
        wrapper = int.from_bytes(wrapper_pointer, "little")
        wrapper_raw = read(wrapper, 16)
        tree, extent = struct.unpack("<QQ", wrapper_raw)
        assert tree and extent
        used, nodes, spans, flags = _tree(lambda off, n: read(tree + off, n), extent)
        assert not flags
        raw = read(tree, used)
        mmap = nodes[MMAP]
        assert all(k not in mmap for k in declared["properties"])
        assert "BootKC-ro" in mmap and len(mmap["BootKC-ro"]) == 16
        query_pointer = read(base + 0x586F8, 8)
        assert int.from_bytes(query_pointer, "little") == tree + spans[MMAP][0]
        old_global = read(base + 0x586F0, 8)
        edits = [dict(path="/chosen/memory-map", key=k,
                      data=struct.pack("<QQ", *v).hex())
                 for k, v in declared["properties"].items()]
        item = dict(raw=raw.hex(), edits=edits, address=tree, capacity=extent)
        if actor == "original":
            serialized = codec.s.source_publish(raw, edits, address=tree, capacity=extent)
            assert serialized["status"] == "PUBLISHED", serialized
        else:
            assert lib is not None
            serialized = codec.run_c(lib, item)
            assert serialized["result"]["status"] == 0, serialized
        write, = serialized["writes"]
        payload = bytes.fromhex(write["data"])
        assert write["address"] == tree and write["length"] == len(payload) <= extent
        end, new_nodes, new_spans, flags = _tree(lambda off, n: payload[off:off+n], len(payload))
        assert end == len(payload) and not flags and new_nodes.keys() == nodes.keys()
        assert all(new_spans[p][0] == spans[p][0] for p in KEEP)
        assert payload[:spans[MMAP][0]] == raw[:spans[MMAP][0]]
        for path, props in nodes.items():
            expected = dict(props)
            if path == MMAP:
                expected.update({e["key"]: bytes.fromhex(e["data"]) for e in edits})
            assert new_nodes[path] == expected, path
        # Validate the whole publication before touching this actor's backing.
        parts = chunks(tree, len(payload))
        assert all(slot <= p["physical"] < p["physical"] + p["bytes"] <= slot + slot_size
                   for p in parts)
        offset, writes = 0, []
        for part in parts:
            data = payload[offset:offset + part["bytes"]]
            reader.write(part["physical"], data)
            writes.append(dict(part, data=data.hex()))
            offset += len(data)
        assert read(tree, len(payload)) == payload
        assert read(base + 0x589A0, 8) == wrapper_pointer and read(wrapper, 16) == wrapper_raw
        assert read(base + 0x586F8, 8) == query_pointer
        assert read(base + 0x586F0, 8) == old_global
        # The real property helper bounds the node traversal by this unchanged range.
        assert tree <= int.from_bytes(query_pointer, "little") < tree + len(payload) <= tree + extent
        result = copy.deepcopy(saved)
        result["overlays"] = reader.state()["overlays"]
        receipt = dict(**declared, actor=actor, tree=tree, wrapper=wrapper,
            wrapper_extent=extent, original_DeviceTree_reserve=[slot, slot+slot_size],
            input_bytes=used, serialized_bytes=len(payload),
            edits=edits, BootKC_ro_own_pair=list(struct.unpack("<QQ", mmap["BootKC-ro"])),
            preserved_node_addresses={p: tree + spans[p][0] for p in KEEP},
            memory_map_query_pointer=int.from_bytes(query_pointer, "little"),
            query_range_preserved=True, wrapper_preserved=True,
            entry_global_before=int.from_bytes(old_global, "little"), entry_global_written=False,
            existing_property_bytes_preserved=True, original_entropy_bytes_preserved=True,
            CPU_keys_roots_source_banks_preserved=True, guest_words_executed=0,
            moved_nodes={p: [tree+spans[p][0], tree+new_spans[p][0]]
                         for p in nodes if spans[p][0] != new_spans[p][0]},
            publication=serialized, physical_writes=writes)
        result["boot_entry_file_ABI_input"] = {k:v for k,v in receipt.items()
            if k not in ("publication", "physical_writes")}
        compressed(out / "raw-input.json.gz", item)
        save(out / "receipt.json", receipt)
        return result, receipt
    finally:
        reader.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=entry.body.PARENT)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    out, co = args.output, args.output / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    case = copy.deepcopy(load(args.parent / "input.json.gz"))
    case["boot_entry_file_ABI_input"] = dict(parameters(case), parent=str(args.parent))
    case["context_scope"] = "BootKC entry function ABI with explicit file-computed/unpublished live ADT input"
    compressed(out / "input.json.gz", case)
    library = build(co / "adt-build")
    receipts, branches = {}, {}
    for actor, source, target, folder in (
        ("original", args.parent / "target.json.gz", out / "target.json.gz", out / "original"),
        ("C", args.parent / "C-v1/C.json.gz", co / "C.json.gz", co)):
        branches[actor], receipts[actor] = prepare(case, load(source), actor, folder, library)
        compressed(target, branches[actor])
    own_writes = [r["publication"]["writes"] for r in receipts.values()]
    assert own_writes[0] == own_writes[1]
    # Ancestor traces have no new execution here; compare only the new live-tree publications.
    report = dict(status="PASS_BOOT_ENTRY_FILE_ABI_INPUTS", **parameters(case),
        independently_serialized_actors=["original", "C"],
        serialized_bytes=receipts["original"]["serialized_bytes"],
        retained_query_addresses=receipts["original"]["preserved_node_addresses"],
        guest_words_executed=0, entry_global_written=False)
    save(out / "checks.json", report)
    print(report["status"], report["serialized_bytes"], flush=True)


if __name__ == "__main__":
    main()
