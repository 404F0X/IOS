"""Continue the CPU6 AP at pmap_bootstrap on its retained arm_vm_init stack.

Only KC compiler storage/constants are added. The root pair, SPTMArgs,
compact-ID slab, phase and software PAuth bank come from each actor's own
accepted image-scan checkpoint. Stop before the first pmap_data_bootstrap BL.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import struct

import pmap_bootstrap_arm_init_check as arm
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, KC, cpu, load, memory, phys, save, section

ENTRY, END = B + 0x8141ACC, B + 0x8141BE0
PMAP, GROUP, NAME = B + 0xAB81820, B + 0xAB81948, B + 0x7059033
DESCRIPTOR, ASIDS = B + 0xAB2C338, B + 0x79D87B4
MUTABLE_STORAGE = ((PMAP, 0xA0), (GROUP, 0x58), (ASIDS, 4))
ROOT = Path("pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection")


def number(cells, address, width=8):
    return int.from_bytes(cpu.read(cells, address, width), "little")


def bind(k, out):
    out.mkdir(parents=True, exist_ok=True)
    spans = [(ENTRY, END), (B + 0x802B5D0, B + 0x802B6A0),
             (B + 0x7FFD9F0, B + 0x7FFDB60),
             (B + 0x8125FCC, B + 0x8126044), (B + 0x7FC68C0, B + 0x7FC6924),
             (B + 0x7FC0A50, B + 0x7FC0B2C)]
    constants = [(B + 0x700EC50, 16), (B + 0x700DA10, 8),
                 (NAME & ~15, 32), (B + 0x7FC6800, 48)]
    words, decoded, cold = clock.bind(k, out, spans, [*MUTABLE_STORAGE, *constants],
        ["xnu-10063.141.1/osfmk/arm/pmap/pmap.c:2175-2265 pmap_bootstrap",
         "osfmk/kern/lock_group.c:lck_grp_init_flags",
         "osfmk/kern/compact_id.c:compact_id_get_locked",
         "21G93 memcpy/strlcpy/SIMD strlen; retained CPU6 early startup phase"])
    assert cpu.read(cold, NAME, 5) == b"pmap\0"
    assert cpu.read(cold, PMAP, 0xA0) == bytes(0xA0)
    assert cpu.read(cold, GROUP, 0x58) == bytes(0x58)
    declarations = []
    for address, size in [*MUTABLE_STORAGE, *constants]:
        raw, source = section(k, address, size)
        declarations.append(dict(address=address, bytes=size, raw=raw.hex(), source=source,
                                 mutable=(address, size) in MUTABLE_STORAGE))
    save(out / "declarations.json", dict(
        declarations=declarations, cold_merge="missing mutable bytes only; retain all live RAM/tags",
        required_upstream=["7A92E04 startup phase", "79D1C48/79D1CC0 defaults",
            "AB2C338 compact descriptor and its produced slab/bitmap",
            "79D90F8 root PA, 79D9100 root VA", "[7AD54B0]+68 ASID count",
            "current AP CPU/SP/Q/origins/PAuth bank"],
        stop_before=dict(pc=END, target=B + 0x814CA24),
        native_boot_admission=False))
    return words, decoded, cold


def inputs(parent, cold):
    pair = arm.resume_pair(parent, ENTRY, END,
                           "same-stack CPU6 pmap_bootstrap entry, lock group and kernel_pmap")
    sequence.fill_mutable(pair, cold, MUTABLE_STORAGE)
    for c in pair:
        cells = memory(c["blocks"])
        clock.add_storage(cells, cold)
        # pmap -70, group -30, compact-ID -70. Other nested string frames
        # have a shallower low-water mark. These are storage, not results.
        clock.add_stack(c, cells, c["sp"] - 0x110, c["sp"])
        c["blocks"] = cpu.blocks(cells)
        c.update(native_boot_admission=False,
                 predecessor_reexecuted=False,
                 atomic_domain="single boot CPU; ordered actual 32-bit LDADD read/write on the same Bus")
    return pair


def check_data(pair, target, own, report):
    before, cells = memory(pair[1]["blocks"]), memory(own["blocks"])
    frame = own["state"]["cpu"]
    assert frame["sp"] == pair[1]["sp"] - 0x70
    assert frame["x"][19] == pair[1]["registers"][0]
    assert frame["x"][23] == PMAP
    returned = own["architecture_events"][-1]
    assert (returned["kind"], returned["pc"], returned["value"]) == (
        18, B + 0x802B69C, B + 0x8141B10)
    assert frame["x"][30] == returned["operand"]
    assert target["trace"][0] == ENTRY and target["trace"][-1] == END - 4
    assert B + 0x814CA24 not in target["trace"]
    sp = frame["sp"]
    for offset, first in ((0x20, 26), (0x30, 24), (0x40, 22), (0x50, 20)):
        for j in range(2):
            assert number(cells, sp + offset + 8 * j) == pair[1]["registers"][first - j]
    assert number(cells, sp + 0x60) == pair[1]["registers"][29]
    signed = number(cells, sp + 0x68)
    assert own["architecture_events"][0]["value"] == signed
    assert number(cells, sp + 0x10) == 0

    root_va, root_pa = number(before, B + 0x79D9100), number(before, B + 0x79D90F8)
    assert struct.unpack("<2Q", cpu.read(cells, PMAP, 16)) == (root_va, root_pa)
    assert cpu.read(cells, PMAP + 0x10, 16) == cpu.read(before, B + 0x700EC50, 16)
    assert number(cells, PMAP + 0x20) == B + 0x79D85B0
    assert number(cells, PMAP + 0x88, 4) == 1
    assert number(cells, PMAP + 0x94, 2) == 0x101
    assert number(cells, PMAP + 0x90, 2) == number(cells, PMAP + 0x98, 2) == 0
    assert number(cells, PMAP + 0x92, 1) == 0 and number(cells, PMAP + 0x9A, 1) == 1
    assert cpu.read(cells, PMAP + 0x60, 16) == bytes(16)
    assert number(cells, PMAP + 0x80) == 0
    rw_flags = 0x42 ^ ((number(before, B + 0x79D1CC0, 4) >> 15) & 2)
    assert cpu.read(cells, PMAP + 0x30, 16) == (
        cpu.read(before, B + 0x700DA10, 8) + struct.pack("<HHI", 0, rw_flags, 0))

    array, bitmap = number(before, DESCRIPTOR), number(before, DESCRIPTOR + 0x60)
    count = number(before, DESCRIPTOR + 0xDC, 4)
    first_free = number(before, DESCRIPTOR + 0xE0, 4)
    word_index = next(i for i in range(16) if number(before, bitmap + 8 * i))
    bitmap_word = number(before, bitmap + 8 * word_index)
    bit = (bitmap_word & -bitmap_word).bit_length() - 1
    identifier = 64 * word_index + bit
    assert number(cells, DESCRIPTOR + 0xDC, 4) == count + 1
    assert number(cells, DESCRIPTOR + 0xE0, 4) == identifier + 1
    assert number(cells, array + 8 * identifier) == GROUP
    assert number(cells, bitmap + 8 * word_index) == bitmap_word & ~(1 << bit)
    flags = number(before, B + 0x79D1C48, 4) | identifier
    assert number(cells, GROUP, 4) == 1 and number(cells, GROUP + 4, 4) == flags
    assert cpu.read(cells, GROUP + 24, 5) == b"pmap\0"
    assert number(cells, GROUP + 0x14, 4) == 1
    assert [a for a in own["accesses"] if a[1] == B + 0x8141BA0] == [
        ["r", B + 0x8141BA0, GROUP + 0x14, 4, "00000000", 0],
        ["w", B + 0x8141BA0, GROUP + 0x14, 4, "01000000", 0]]

    args = number(before, B + 0x7AD54B0)
    asids = number(before, args + 0x68, 4)
    bitmap_bytes = (((asids + 63) & 0xFFFFFFFF) >> 3) & 0x1FFFFFF8
    assert number(cells, ASIDS, 4) == asids and frame["x"][25] == bitmap_bytes
    assert cpu.read(cells, args, 392) == cpu.read(before, args, 392)
    assert cpu.read(cells, B + 0x79D90F8, 16) == cpu.read(before, B + 0x79D90F8, 16)
    report.update(kernel_pmap=hex(PMAP), root_VA=hex(root_va), root_PA=hex(root_pa),
                  page_attributes=hex(B + 0x79D85B0), lock_group=hex(GROUP),
                  compact_ID=identifier, previous_compact_count=count,
                  previous_first_free=first_free, compact_count=count + 1,
                  rw_flags=hex(rw_flags), num_asids=asids, asid_bitmap_bytes=bitmap_bytes,
                  original_vstart=hex(frame["x"][19]), outer_signed_LR=hex(signed),
                  PAuth_actions=len(own["architecture_events"]),
                  pmap_data_bootstrap_executed=False, old_scope_words_reexecuted=0,
                  actual_main=False, native_boot_admission=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--q", type=Path, default=Path("../.."))
    parser.add_argument("--kernel", type=Path,
        default=Path("../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload"))
    args = parser.parse_args()
    root = args.q / ROOT
    parent, out = root / "arm-init/layout/debug/images", root / "pmap-entry"
    if (out / "C-v1/checks.json").exists():
        print(load(out / "C-v1/checks.json"))
        return
    k = KC(args.kernel)
    bound = bind(k, out)
    pair = inputs(parent, bound[2])
    save(out / "experiment.json", dict(
        hypothesis="the accepted CPU6 image-scan endpoint can initialize pmap's static lock group and kernel_pmap on its own live stack",
        expected="live compact ID, root VA/PA, static SIMD attributes, zero SPTMArgs+68 retained through first data-bootstrap BL boundary",
        rejected_by="any strict dependency or ordered access, full known RAM, symbolic-tag, CPU, SIMD or PAuth mismatch",
        parent=str(parent), old_scope_words_reexecuted=0, native_boot_admission=False))
    (out / "C-v1").mkdir(exist_ok=True)
    if (out / "step-target.json.gz").exists() and (out / "C-v1/step-C.json.gz").exists():
        assert load(out / "input.json.gz") == pair[0]
        assert load(out / "C-v1/own-input.json.gz") == pair[1]
        target, own = load(out / "step-target.json.gz"), load(out / "C-v1/step-C.json.gz")
        report = phys.compare_state(pair[1], target, own, out / "C-v1/difference.json",
                                    target_input=pair[0])
        report.update(entry=hex(ENTRY), stop=hex(target["stop"]), native_boot_admission=False)
    else:
        lib = phys.build_library(out / "C-v1", extra_sources=[
            sequence.HERE / "pmap_bootstrap_dt.c", sequence.HERE / "pmap_bootstrap_startup_sequence.c"])
        target, own, report = sequence.run(out, lib, bound, pair)
    check_data(pair, target, own, report)
    sequence.finish(out, report)


if __name__ == "__main__":
    main()
