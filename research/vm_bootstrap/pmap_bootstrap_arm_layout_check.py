"""Resume CPU6 arm_vm_init through the actual kernel/fileset Mach-O scans."""

from __future__ import annotations

import struct

import arm_vm_layout_check as prior
import pmap_bootstrap_arm_collection as collection
import pmap_bootstrap_arm_init_check as arm
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, boot, cpu, memory, phys, save, section

ENTRY, FILESET, PROTECTION = B + 0x8150028, B + 0x8150950, B + 0x8151668
HEADER = B + 0x700C000
MEMBER_MUTABLE = [(B + a, 8) for a in prior.OUTPUTS]
FILESET_MUTABLE = [(B + 0x79D91D0, 48), (B + 0x79D9200, 0x70), (B + 0x79D9070, 8),
                   (B + 0xABA3A70, 8), (B + 0xABA2AB8, 8), (B + 0xAB82148, 4),
                   (B + 0x7A9AA30, 8)]
PROTECTION_MUTABLE = [(B + 0x7AD5490, 8), (B + 0x79D9018, 0x38),
                      (B + 0x79D9068, 8), (B + 0x79D9078, 8)]
BOOTKC_MUTABLE = [(B + 0xABEB8A8, 88), (B + 0x7A65470, 4),
                  (B + 0x7A65478, 8), (B + 0xAB81D98, 4)]
TAIL_MUTABLE = [(B + 0xABEBB68, 8), (B + 0x79D89DC, 4), (B + 0xAB9A148, 8),
                (B + 0xABA2AC0, 8), (B + 0x7AD5210, 0x60), (B + 0x7A92D38, 8),
                (B + 0x7A91C78, 8)]


def bind(k, out, start, end, mutable):
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, cold = clock.bind(k, out, [(start, end)], mutable,
        ["osfmk/arm64/sptm/arm_init_sptm.c:1617-1710", "arm_vm_layout.c", "macho_query.c"])
    qw, qd, proof = boot.dt.vr.source(k, [B + 0x7FC6950, B + 0x85CF034])
    save(out / "macho-query-source.json", proof)
    declarations = []
    for address in [B + x for x in prior.NAMES] + [B + 0x7FC6940]:
        size = 16 if address == B + 0x7FC6940 else 32
        data, source = section(k, address, size)
        clock.add_storage(cold, dict(enumerate(data, address)))
        declarations.append(dict(address=address, data=data.hex(), source=source))
    member = k.members["com.apple.kernel"]
    offset = member["header"]
    size = 32 + struct.unpack_from("<I", k.raw, offset + 20)[0]
    clock.add_storage(cold, dict(enumerate(k.raw[offset:offset + size], member["va"])))
    save(out / "immutable-layout-inputs.json", dict(kernel_member_header=dict(address=member["va"],
         file_offset=offset, bytes=size), declarations=declarations))
    return words | qw, decoded | qd, cold


def run_member(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = arm.resume_pair(parent, ENTRY, FILESET, "CPU6 same-stack kernel member layout")
    words, decoded, cold = bind(k, out, ENTRY, FILESET, MEMBER_MUTABLE)
    sequence.fill_mutable(pair, cold, MEMBER_MUTABLE)
    target, own, report = sequence.run(out, lib, (words, decoded, cold), pair)
    cells, before = memory(own["blocks"]), memory(pair[1]["blocks"])
    assert arm.number(cells, pair[1]["sp"] + 0x38) == pair[1]["registers"][23]
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"]
    found = []
    for command in range(HEADER + 32, HEADER + 32 + struct.unpack_from("<I", k.raw, k.members["com.apple.kernel"]["header"] + 20)[0], 8):
        # The saved guest accesses identify matching commands. Values below
        # are still checked against their original command bytes.
        if any(mode == "r" and a == command + 0x18 for mode, pc, a, *_ in target["accesses"]):
            if command in before and arm.number(before, command, 4) == 0x19:
                found.append(cpu.read(before, command + 8, 16).split(b"\0")[0].decode())
    assert len(found) == 17
    assert struct.unpack("<2Q", cpu.read(cells, B + 0x79D9128, 8) + cpu.read(cells, B + 0x79D9010, 8)) == (0xC8000, HEADER)
    report.update(member_segments=found, physmap_end_spill=hex(arm.number(cells, pair[1]["sp"] + 0x38)),
                  next_read="collection_mach_headers[0]")
    sequence.finish(out, report)


def run_fileset(k, root, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = arm.resume_pair(parent, FILESET, PROTECTION, "CPU6 kernel collection layout corrections")
    words, decoded, cold = bind(k, out, FILESET, B + 0x8150E04, FILESET_MUTABLE)
    sequence.fill_mutable(pair, cold, FILESET_MUTABLE)
    # Runtime KC publications are taken from each actor's own saved producer.
    collection.admit(k, root.parents[6], out, pair)
    target, own, report = sequence.run(out, lib, (words, decoded, cold), pair)
    cells = memory(own["blocks"])
    assert arm.number(cells, B + 0x79D9070) == arm.number(cells, collection.HIGHEST)
    assert arm.number(cells, B + 0xABA3A70) == 0x4000
    assert arm.number(cells, B + 0xABA2AB8) == 0x3FFF
    assert arm.number(cells, B + 0xAB82148, 4) == 14
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"]
    assert own["state"]["cpu"]["x"][30] == B + 0x8150E04
    assert target["trace"][-1] == B + 0x8150E00
    ranges = {}
    for label, lo, hi in (
        ("kernel", 0x79D9218, 0x79D9200),
        ("kernel_data", 0x79D9208, 0x79D9210),
        ("kext_text", 0x79D9230, 0x79D9228),
        ("prelink_info", 0x79D9240, 0x79D9248),
        ("linkedit", 0x79D9250, 0x79D9258),
        ("prelink_data", 0x79D9260, 0x79D9268),
    ):
        first, last = arm.number(cells, B + lo), arm.number(cells, B + hi)
        assert first <= last
        ranges[label] = [hex(first), hex(last)]
    report.update(layout_ranges=ranges, highest_kc=hex(arm.number(cells, collection.HIGHEST)),
                  next_call="arm_vm_prot_init", unchanged_sp=hex(pair[1]["sp"]))
    sequence.finish(out, report)


def run_protection(k, root, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    end = B + 0x8150E04
    pair = arm.resume_pair(parent, PROTECTION, end, "CPU6 same-stack protected range discovery")
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, cold = clock.bind(k, out, [(PROTECTION, B + 0x8151968),
        (B + 0x8726C8C, B + 0x8726D1C)], PROTECTION_MUTABLE,
        ["osfmk/arm64/sptm/arm_init_sptm.c:1212-1345"])
    dw, dd, proof = sequence.dispatch.dt.dt.bind(k)
    save(out / "secure-dt-source.json", proof)
    for address, size in ((0x708DC6F, 18), (0x708DC81, 11), (0x705B806, 6), (0x705B80C, 18)):
        data, source = section(k, B + address, size)
        clock.add_storage(cold, dict(enumerate(data, B + address)))
    sequence.fill_mutable(pair, cold, PROTECTION_MUTABLE)
    collection.admit(k, root.parents[6], out, pair, include_bounds=True)
    target, own, report = sequence.run(out, lib, (words | dw, decoded | dd, cold), pair)
    cells = memory(own["blocks"])
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"]
    assert target["trace"].count(B + 0x8700A50) == 1
    assert all(target["trace"].count(B + pc) == 1 for pc in (0x81517A8, 0x8151880, 0x81518AC))
    assert B + 0x81517B4 in target["trace"] and B + 0x815188C in target["trace"]
    assert B + 0x81518C4 not in target["trace"]
    assert arm.number(cells, B + 0x79D9028) == B + 0x40180000
    assert arm.number(cells, B + 0x79D9030) == 0x4000
    assert arm.number(cells, B + 0x79D9068) == arm.number(cells, B + 0x79D9038)
    assert arm.number(cells, B + 0x79D9078) == arm.number(cells, B + 0x79D9070)
    report.update(lookup="chosen/memory-map", TrustCache=dict(physical="0x3000180000",
                  virtual=hex(arm.number(cells, B + 0x79D9028)), size=0x4000), AuxKC_header=0,
                  protected_start=hex(arm.number(cells, B + 0x79D9038)),
                  protected_end=hex(arm.number(cells, B + 0x79D9048)),
                  authenticated_return=hex(end))
    sequence.finish(out, report)


def run_bootkc(k, root, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = arm.resume_pair(parent, B + 0x8150E04, B + 0x8150F60,
                           "CPU6 same-stack BootKC DT ranges")
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, cold = clock.bind(k, out,
        [(B + 0x8150E04, B + 0x8150EE0), (B + 0x8150F24, B + 0x8150F60)], BOOTKC_MUTABLE,
        ["osfmk/arm64/sptm/arm_init_sptm.c:arm_get_bootkc_ranges_from_DT", "bootkc_ranges.c"])
    dw, dd, proof = sequence.dispatch.dt.dt.bind(k)
    save(out / "secure-dt-source.json", proof)
    collection.admit_boot_names(k, root.parents[6], out, pair, cold)
    sequence.fill_mutable(pair, cold, BOOTKC_MUTABLE)
    target, own, report = sequence.run(out, lib, (words | dw, decoded | dd, cold), pair)
    cells = memory(own["blocks"])
    assert arm.number(cells, B + 0x7A65470, 4) == arm.number(cells, B + 0xABEB8F8, 4) == 5
    assert arm.number(cells, B + 0xAB81D98, 4) == arm.number(cells, B + 0xABEB8FC, 4) == 7
    assert arm.number(cells, B + 0x7A65478) == B + 0xABEB8A8
    ranges = struct.unpack("<10Q", cpu.read(cells, B + 0xABEB8A8, 80))
    expected = [(0x3000400000, 0x8000), (0x3000408000, 0x4000), (0x300040C000, 0x4000),
                (0x3000410000, 0x8000), (0x3000418000, 0x4000)]
    assert list(zip(ranges[::2], ranges[1::2])) == [(lo, lo + size) for lo, size in expected]
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"]
    returned = own["architecture_events"][-1]
    assert returned["kind"] == 18 and returned["value"] == B + 0x8150E94
    assert own["state"]["cpu"]["x"][30] == returned["operand"]
    report.update(range_count=5, total_pages=7,
                  physical_ranges=[[hex(lo), hex(hi)] for lo, hi in zip(ranges[::2], ranges[1::2])])
    sequence.finish(out, report)


def run_tail(k, root, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = arm.resume_pair(parent, B + 0x8150F60, B + 0x8141ACC,
                           "CPU6 arm_vm_init suffix before SPTM/TXM debug headers")
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, cold = clock.bind(k, out, [(B + 0x8150F60, B + 0x8151298)],
        [*TAIL_MUTABLE, (B + 0x79D9050, 16)],
        ["osfmk/arm64/sptm/arm_init_sptm.c:1726-1777", "arm_vm_offsets.c"])
    sequence.fill_mutable(pair, cold, TAIL_MUTABLE)
    target, own, report = sequence.run(out, lib, (words, decoded, cold), pair,
                                       missing_memory=(B + 0x81510E8, 0x10, 8))
    cells = memory(own["blocks"])
    args = arm.number(cells, B + 0x7AD54B0)
    assert arm.number(cells, args + 0x60) == 0
    assert arm.number(cells, B + 0xABEBB68) == B + 0x7A65238
    assert arm.number(cells, B + 0x79D89DC, 4) == 1
    assert arm.number(cells, B + 0xABA2AC0) == 0x20000000
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"]
    report.update(continuation_complete=False, missing="SPTMArgs.debug_header",
                  carrier=hex(args), field=hex(args + 0x60), value=0,
                  stopped_read=dict(pc=hex(B + 0x81510E8), address="0x10", bytes=8))
    sequence.finish(out, report)


def main():
    root, k = clock.arguments()
    out = root / "arm-init/layout"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    lib = phys.build_library(co, extra_sources=[sequence.HERE / "pmap_bootstrap_dt.c",
                                                sequence.HERE / "pmap_bootstrap_startup_sequence.c"])
    run_member(k, out.parent / "vm-entry", out / "kernel-member", lib)
    run_fileset(k, root, out / "kernel-member", out / "fileset", lib)
    run_protection(k, root, out / "fileset", out / "protection", lib)
    run_bootkc(k, root, out / "protection", out / "bootkc", lib)
    run_tail(k, root, out / "bootkc", out / "vm-tail", lib)


if __name__ == "__main__":
    main()
