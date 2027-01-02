"""Attach the two existing zero-slide KC producer results to each CPU6 frame."""

from __future__ import annotations

import struct

import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, cpu, load, memory, save
from kernel_collection_check import HEADER

POINTER, HIGHEST = B + 0x7AD5400, B + 0x79D8968
SETTER_STORE, HIGHEST_STORE = B + 0xA8C8C38, B + 0xA8C8BAC


def publication(result, address, pc):
    """The consumed field must come from the producer's actual store."""
    stores = [e for e in result["accesses"] if e[0] == "w" and e[2] == address]
    _, writer, _, width, raw = stores[-1]
    assert writer == pc and width == 8
    return bytes.fromhex(raw)


def admit(k, q, out, pair, *, include_bounds=False):
    parent = q / "kernel-collection-producer"
    assert struct.unpack_from("<I", k.raw, 12)[0] == 0xC  # MH_FILESET
    header_size = 32 + struct.unpack_from("<I", k.raw, 20)[0]
    actors = []
    for recipient, name, setter_file, adjust_file in (
        (pair[0], "guest", "setter-target.json.gz", "adjust-target.json.gz"),
        (pair[1], "C", "C/setter-C.json.gz", "C/adjust-C.json.gz"),
    ):
        setter, adjust = load(parent / setter_file), load(parent / adjust_file)
        assert setter["status"] == adjust["status"] == 0
        pointer = publication(setter, POINTER, SETTER_STORE)
        highest = publication(adjust, HIGHEST, HIGHEST_STORE)
        bounds = [(B + address, publication(adjust, B + address, B + writer), B + writer)
                  for address, writer in ((0x79D8960, 0xA8C8B9C), (0x79D8970, 0xA8C8BB4),
                                          (0x79D8978, 0xA8C8BC0))] if include_bounds else []
        assert int.from_bytes(pointer, "little") == HEADER
        # Admit the complete load-command region, independent of which
        # commands the running CPU will visit during the six lookups.
        header = cpu.read(memory(adjust["blocks"]), HEADER, header_size)
        assert header == k.raw[:header_size]
        cells = memory(recipient["blocks"])
        unknown = {row[0] for row in recipient["unknown_memory"]}
        for address, data in ((POINTER, pointer), (HIGHEST, highest), (HEADER, header),
                              *((address, data) for address, data, _ in bounds)):
            assert unknown.isdisjoint(range(address, address + len(data)))
            clock.add_storage(cells, dict(enumerate(data, address)))
        recipient["blocks"] = cpu.blocks(cells)
        actors.append(dict(actor=name, setter=setter_file, adjust=adjust_file,
                           pointer_writer=hex(SETTER_STORE), header=hex(HEADER),
                           highest_writer=hex(HIGHEST_STORE), highest=hex(int.from_bytes(highest, "little")),
                           protected_bounds=[dict(address=hex(a), writer=hex(pc), value=hex(int.from_bytes(data, "little")))
                                             for a, data, pc in bounds]))
    save(out / "arm-collection-admissions.json", dict(
        build="21G93", source=str(parent), software_slide=0, outer_header_bytes=header_size,
        file_offset=0, actors=actors))


def admit_boot_names(k, q, out, pair, cold):
    """Read five name-pointer publications from each saved page-fixup actor."""
    from pmap_bootstrap_cpu_selection_check import section
    parent = q / "bootkc-dt-ranges"
    actors = []
    for recipient, actor, filename in (
        (pair[0], "guest", "five-ranges-real-fixup-and-cache-fixup-target.json.gz"),
        (pair[1], "C", "C2/five-ranges-real-fixup-and-cache-C.json.gz"),
    ):
        result = load(parent / filename)
        assert result["status"] == 0
        cells = memory(recipient["blocks"])
        unknown = {row[0] for row in recipient["unknown_memory"]}
        names = []
        for index in range(5):
            address = B + 0x7A64000 + index * 8
            data = publication(result, address, B + 0xA8C8498)
            raw, source = section(k, address, 8)
            pointer = int.from_bytes(data, "little")
            assert pointer == HEADER + (int.from_bytes(raw, "little") & 0x3FFFFFFF)
            assert unknown.isdisjoint(range(address, address + 8))
            clock.add_storage(cells, dict(enumerate(data, address)))
            name, receipt = section(k, pointer, 10)
            clock.add_storage(cold, dict(enumerate(name, pointer)))
            names.append(dict(slot=hex(address), writer=hex(B + 0xA8C8498), pointer=hex(pointer),
                              encoded=raw.hex(), source=source, name=name.decode().rstrip("\0")))
        recipient["blocks"] = cpu.blocks(cells)
        actors.append(dict(actor=actor, source=str(parent / filename), names=names))
    save(out / "bootkc-name-publications.json", dict(software_slide=0, native_complete_fixups=False,
                                                     actors=actors))
