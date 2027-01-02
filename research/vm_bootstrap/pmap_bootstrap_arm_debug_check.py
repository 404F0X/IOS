"""Project each current SPTM actor's debug data into the sparse AP function Bus.

The three-instruction SPTM publisher and AP memcpy8 are explicit component
ABIs. Only the latter's RAM/tags return to the suspended AP CPU. Projection
does not install AP page tables or establish native boot admission.
"""
from __future__ import annotations

import argparse
import copy
from pathlib import Path
import struct

import pmap_bootstrap_arm_init_check as arm
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_timebase_check as clock
import sptm_main_fixups_check as monitor
from sptm_loader_backing import LoaderBacking
from pmap_bootstrap_cpu_selection_check import B, cpu, load, memory, phys, save, section

MISSING, IMAGES, PMAP = B + 0x81510E8, B + 0x81510E0, B + 0x8141ACC
COPY, COPY_RETURN = B + 0x7FC0A50, B + 0x814F710
SOURCE, DEST = 0x9A01060, B + 0x79D8EC8
IMAGE_STORAGE = [(B + 0x7AD5220, 0x50)]
PUBLISHER = Path("sptm-entry-slot-cpu/j717ap-cpus/reservation/permissions/serial-cpu/"
                 "cpu-init/stacks/all-stacks/debug-publish")
ROOT = Path("pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection")
MASK = (1 << 64) - 1


class Projection:
    """Read-only walks of one actor's own saved TTBR and physical backing."""

    def __init__(self, case, saved, source):
        self.case, self.saved, self.source = case, saved, source
        self.reader = LoaderBacking(case["plan"])
        for block in saved["overlays"]:
            self.reader.write(block["address"], bytes.fromhex(block["data"]))
        self.roots = dict(saved["architecture"]["registers"])
        self.reads = []

    def close(self):
        self.reader.close()

    def read(self, address, size, role):
        data, cursor = bytearray(), address
        while cursor < address + size:
            count = min(address + size - cursor, 0x4000 - (cursor & 0x3FFF))
            root = self.roots["ttbr1_el1" if cursor >> 63 else "ttbr0_el1"]
            physical, path = monitor.mmu.tables.walk(self.reader, root, cursor)
            if physical is None:
                raise ValueError(("unmapped SPTM producer VA", hex(cursor), role))
            raw = self.reader.read(physical, count)
            assert len(raw) == count
            self.reads.append(dict(role=role, VA=cursor, PA=physical, bytes=count,
                                   root=root, path=path, data=raw.hex(), source=str(self.source)))
            data.extend(raw)
            cursor += count
        return bytes(data)

    def publication(self):
        base = monitor.base(self.case)
        slot, writer = base + 0xA5018 + 0x60, base + 0x75E74
        found = []
        for access, translated in zip(self.saved["accesses"],
                                      self.saved["translated_accesses"], strict=True):
            if access[0] == "w" and access[1] == writer and access[2] == slot:
                assert access[3] == translated["bytes"] == 8
                assert translated["VA"] == slot and translated["pc"] == writer
                found.append((access, translated))
        assert len(found) == 1, ("missing actual Args+60 STR", hex(writer), hex(slot))
        access, translated = found[0]
        data = self.read(slot, 8, "actual static Args.debug_header publication")
        assert data == bytes.fromhex(access[4])
        assert self.reads[-1]["PA"] == translated["PA"]
        return slot, data, dict(pc=writer, access=access, translated=translated)

    def image(self, header, role):
        prefix = self.read(header, 32, role + " Mach-O header")
        assert struct.unpack_from("<I", prefix)[0] == 0xFEEDFACF
        commands = struct.unpack_from("<I", prefix, 20)[0]
        body = self.read(header + 32, commands, role + " complete load commands")
        return prefix + body


def image_geometry(data):
    count, size = struct.unpack_from("<II", data, 16)
    assert len(data) == 32 + size
    offset, text, highest = 32, None, 0
    for _ in range(count):
        kind, width = struct.unpack_from("<II", data, offset)
        assert width >= 8 and offset + width <= len(data)
        if kind == 0x19:
            address, length = struct.unpack_from("<QQ", data, offset + 24)
            highest = max(highest, (address + length) & MASK)
            if data[offset + 8:offset + 24].split(b"\0", 1)[0] == b"__TEXT":
                assert text is None
                text = address
        offset += width
    assert offset == len(data) and text is not None
    return dict(commands=count, command_bytes=size, unslid_base=text, unslid_top=highest)


def project_pair(publisher, out, pair):
    case = load(publisher / "input.json.gz")
    receipts, image_sets = [], []
    for own, c in zip((False, True), pair, strict=True):
        source = publisher / ("C-v1/C.json.gz" if own else "target.json.gz")
        saved = load(source)
        assert saved.get("status", saved.get("result", {}).get("status", 0)) == 0
        projection = Projection(case, saved, source)
        try:
            slot, published, writer = projection.publication()
            debug = int.from_bytes(published, "little")
            table = projection.read(debug, 0x30, "current SPTM debug header")
            assert table[:8] == b"DEBG\x02\0\0\0"
            assert int.from_bytes(table[8:16], "little") == 3
            sptm, kernel, txm = struct.unpack_from("<3Q", table, 0x10)
            images = [(sptm, projection.image(sptm, "SPTM")),
                      (txm, projection.image(txm, "TXM"))]
            blocks = [(slot, published), (debug, table), *images]
            cells = memory(c["blocks"])
            unknown = {row[0] for row in c["unknown_memory"]}
            for address, raw in blocks:
                assert unknown.isdisjoint(range(address, address + len(raw)))
                clock.add_storage(cells, dict(enumerate(raw, address)))
            assert unknown.isdisjoint(range(SOURCE, SOURCE + 8))
            previous = cpu.read(cells, SOURCE, 8)
            assert previous == bytes(8), "SPTM raw input must retain its saved missing-debug value"
            cells.update(enumerate(published, SOURCE))
            c.update(blocks=cpu.blocks(cells), native_boot_admission=False,
                     actual_main=False,
                     debug_projection="read-only same-VA data admission into AP sparse function Bus; no AP MMU mapping")
            geometry = [dict(VA=address, **image_geometry(raw)) for address, raw in images]
            receipts.append(dict(actor="C" if own else "target", source=str(source),
                                 publisher_scope="independent three-instruction Args+60 component ABI",
                                 publisher_actual_main=False, native_boot_admission=False,
                                 root=projection.roots["ttbr1_el1"], writer=writer,
                                 debug_header=debug, kernel_header=kernel, images=geometry,
                                 AP_raw_source=dict(address=SOURCE, bytes=8, previous=previous.hex(),
                                                    data=published.hex(), source_VA=slot),
                                 projected_blocks=[dict(address=a, data=raw.hex()) for a, raw in blocks],
                                 reads=projection.reads))
            image_sets.append((blocks, geometry))
        finally:
            projection.close()
    assert image_sets[0] == image_sets[1]
    save(out / "projection-source.json", dict(
        scope="read-only data projection into AP sparse function Bus",
        AP_page_tables_installed=False, native_boot_admission=False,
        SPTM_actual_main_advanced=False, actors=receipts))
    return receipts


def bind_copy(k, out):
    out.mkdir(parents=True, exist_ok=True)
    return clock.bind(k, out, [(COPY, B + 0x7FC0B2C)], [],
                      ["osfmk/arm64/memcpy.s", "explicit memcpy8 component ABI"])


def bind_images(k, out):
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, cold = clock.bind(k, out, [(IMAGES, B + 0x8151298)], IMAGE_STORAGE,
        ["osfmk/arm64/sptm/arm_init_sptm.c:1726-1777", "arm_vm_offsets.c"])
    qw, qd, proof = sequence.dispatch.dt.dt.vr.source(k, [B + 0x7FC6950])
    save(out / "macho-compare-source.json", proof)
    for address, size in ((B + 0x70A221A, 32), (B + 0x7FC6940, 16)):
        raw, _ = section(k, address, size)
        clock.add_storage(cold, dict(enumerate(raw, address)))
    return words | qw, decoded | qd, cold


def copy_inputs(paused):
    pair = copy.deepcopy(paused)
    for c in pair:
        c.update(entry=COPY, stop_pc=COPY_RETURN, actual_main=False,
                 component_scope="explicit actual memcpy8 ABI; parent AP CPU remains suspended")
        for index, value in ((0, DEST), (1, SOURCE), (2, 8), (30, COPY_RETURN)):
            c["registers"][index] = value
            c["known_mask"] |= 1 << index
            c["origin"][index] = 0
        cells = memory(c["blocks"])
        clock.add_stack(c, cells, c["sp"] - 16, c["sp"])
        c["blocks"] = cpu.blocks(cells)
    return pair


def run_copy(k, out, lib, paused):
    pair = copy_inputs(paused)
    if (out / "C-v1/checks.json").exists():
        assert load(out / "input.json.gz") == pair[0]
        assert load(out / "C-v1/own-input.json.gz") == pair[1]
        return load(out / "step-target.json.gz"), load(out / "C-v1/step-C.json.gz")
    target, own, report = sequence.run(out, lib, bind_copy(k, out), pair)
    before, after = memory(pair[1]["blocks"]), memory(own["blocks"])
    assert cpu.read(after, DEST, 8) == cpu.read(before, SOURCE, 8)
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"]
    assert own["state"]["origin"][19:30] == pair[1]["origin"][19:30]
    assert own["state"]["cpu"]["x"][19:30] == pair[1]["registers"][19:30]
    for mode, pc, address, width, *_ in own["accesses"]:
        if mode == "w":
            assert (address, width) in ((DEST, 8), (pair[1]["sp"] - 16, 8), (pair[1]["sp"] - 8, 8))
    writes = [row for row in own["accesses"] if row[0] == "w" and row[2] == DEST]
    assert len(writes) == 1 and writes[0][1] == B + 0x7FC0AFC
    report.update(component_ABI=True, actual_main=False, bytes_copied=8,
                  source=hex(SOURCE), destination=hex(DEST),
                  signed_helper_LR=hex(own["state"]["cpu"]["x"][30]))
    sequence.finish(out, report)
    return target, own


def carry_ram(paused, target, own):
    pair = copy.deepcopy(paused)
    for c, produced in zip(pair, (target, own), strict=True):
        c.update(blocks=produced["blocks"], entry=IMAGES, stop_pc=PMAP,
                 component_scope="same AP continuation: re-read debug dependency and compute SPTM/TXM bounds")
    pair[1]["unknown_memory"] = own["unknown_memory"]
    retained = set(pair[1]["retained_verified_bytes"])
    retained.update(a + j for mode, pc, a, n, *_ in own["accesses"] if mode == "w" for j in range(n))
    for c in pair:
        c["retained_verified_bytes"] = sorted(retained)
    # Carry no memcpy GPR, SIMD, NZCV, SP, LR, register-origin or CPU bank.
    for parent, child in zip(paused, pair, strict=True):
        for key in ("registers", "sp", "origin", "known_mask", "initial_q", "initial_nzcv",
                    "q_known_mask", "q_known", "nzcv_known", "architecture", "pauth"):
            assert child[key] == parent[key], key
    return pair


def run_images(k, out, lib, pair, receipts):
    bound = bind_images(k, out)
    sequence.fill_mutable(pair, bound[2], IMAGE_STORAGE)
    for c in pair:
        cells = memory(c["blocks"])
        clock.add_storage(cells, bound[2])
        c["blocks"] = cpu.blocks(cells)
    if (out / "C-v1/checks.json").exists():
        assert load(out / "input.json.gz") == pair[0]
        assert load(out / "C-v1/own-input.json.gz") == pair[1]
        return load(out / "C-v1/checks.json")
    target, own, report = sequence.run(out, lib, bound, pair)
    cells, before = memory(own["blocks"]), memory(pair[1]["blocks"])
    images = {}
    for label, output, geometry in zip(("SPTM", "TXM"), (B + 0x7AD5220, B + 0x7AD5248),
                                       receipts[1]["images"], strict=True):
        slide = (geometry["VA"] - geometry["unslid_base"]) & MASK
        expected = (geometry["unslid_base"], geometry["unslid_top"], geometry["VA"],
                    (slide + geometry["unslid_top"]) & MASK, slide)
        observed = struct.unpack("<5Q", cpu.read(cells, output, 40))
        assert observed == expected
        images[label] = dict(zip(("unslid_base", "unslid_top", "slid_base", "slid_top", "slide"),
                                 (hex(value) for value in observed), strict=True))
    for block in receipts[1]["projected_blocks"]:
        assert cpu.read(cells, block["address"], len(block["data"]) // 2).hex() == block["data"]
    assert cpu.read(cells, SOURCE, 8) == cpu.read(before, SOURCE, 8) == cpu.read(cells, DEST, 8)
    dynamic = (arm.number(before, pair[1]["sp"] + 0x38) + 0x1FFFFFF) & ~0x1FFFFFF & MASK
    frame = own["state"]["cpu"]
    assert frame["x"][0] == dynamic and frame["sp"] == pair[1]["sp"]
    assert frame["x"][30] == B + 0x8151298 and target["trace"][-1] == B + 0x8151294
    assert target["trace"][:3] == [B + pc for pc in (0x81510E0, 0x81510E4, 0x81510E8)]
    report.update(images=images, pmap_argument=hex(dynamic), pmap_entry=hex(PMAP),
                  pmap_executed=False, native_boot_admission=False,
                  preserved_AP_parent_CPU_before_continuation=True,
                  reused_parent_words=47, old_parent_words_reexecuted=0,
                  dependency_LDRs_reexecuted=2)
    sequence.finish(out, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--q", type=Path, default=Path("../.."))
    parser.add_argument("--kernel", type=Path,
        default=Path("../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"))
    parser.add_argument("--publisher", type=Path)
    args = parser.parse_args()
    root, publisher = args.q / ROOT, args.publisher or args.q / PUBLISHER
    out = root / "arm-init/layout/debug"
    if (out / "C-v1/checks.json").exists():
        print(load(out / "C-v1/checks.json"))
        return
    for relative in ("input.json.gz", "target.json.gz", "C-v1/C.json.gz"):
        if not (publisher / relative).exists():
            raise FileNotFoundError("current-domain debug publisher not yet saved: " + str(publisher / relative))
    out.mkdir(parents=True, exist_ok=True)
    paused = arm.resume_pair(root / "arm-init/layout/vm-tail", MISSING, PMAP,
                             "AP paused at missing current-domain SPTM debug link")
    # Unicorn's failed LDR may have modified its destination before the strict
    # read hook stopped it. Resume the saved pre-instruction CPU, as the typed
    # actor and the previous phase's state comparator already do.
    stopped = load(root / "arm-init/layout/vm-tail/step-target.json.gz")
    assert (stopped["status"], stopped["stop"]) == (1, MISSING)
    frame = stopped["strict_before_frame"]
    assert frame["pc"] == MISSING
    paused[0].update(registers=frame["x"].copy(), sp=frame["sp"],
                     initial_nzcv=frame["nzcv"] << 28, initial_q=frame["q"])
    for c in paused:
        c["parent_resume_frame"] = "strict pre-LDR CPU at 81510E8; dependency loads restart at 81510E0"
    receipts = project_pair(publisher, out, paused)
    from pmap_bootstrap_cpu_selection_check import KC
    k = KC(args.kernel)
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    lib = phys.build_library(co, extra_sources=[sequence.HERE / "pmap_bootstrap_dt.c",
                                                sequence.HERE / "pmap_bootstrap_startup_sequence.c"])
    target, own = run_copy(k, out / "copy-pre-fault", lib, paused)
    pair = carry_ram(paused, target, own)
    report = run_images(k, out / "images", lib, pair, receipts)
    save(co / "checks.json", dict(report, debug_projection_source="../projection-source.json",
                                  copy_checks="../copy-pre-fault/C-v1/checks.json",
                                  image_checks="../images/C-v1/checks.json"))


if __name__ == "__main__":
    main()
