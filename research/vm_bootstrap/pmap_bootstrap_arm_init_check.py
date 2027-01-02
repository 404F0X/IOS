"""Continue the CPU6 arm_init callers from their saved LOCKS return frames."""

from __future__ import annotations

import struct

import pmap_bootstrap_arm_cache as cache
import pmap_bootstrap_arm_cpu as arm_cpu
import pmap_bootstrap_arm_cpu_tail as cpu_tail
import pmap_bootstrap_arm_processor as processor
import pmap_bootstrap_arm_processor_publish as publish
import pmap_bootstrap_arm_maxmem as maxmem
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_startup_sort_check as sort
import pmap_bootstrap_startup_tunable as tunable
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, cpu, load, memory, phys, pte, save
from pmap_bootstrap_startup_groups_check import number

TIMER_CALL, CPU_CALL, PROCESSOR_CALL = B + 0x814FAB4, B + 0x814FAB8, B + 0x814FABC
MIDR, CLIDR = B + 0x8153034, B + 0x81544FC
TOPOLOGY = B + 0x7A65238
P_SLOT = cache.ARRAY + 2 * 0x30
LINUX = "https://github.com/torvalds/linux/blob/e1a93c1918306748a44cba93fdb3acc0cbfc2c68/arch/arm64/"
M1N1 = "https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/midr.h#L46-L47"
QUEUE, PUBLISHED = B + 0xAB2DFB0, B + 0xABE2310
PRIORITY_NS, PRIORITY_TICKS = B + 0xAB2F9B8, B + 0xAB9A66C
SCAN_US, ADJUST = B + 0xAB2DF90, B + 0xAB56AC8
TIMER_MUTABLE = [(QUEUE, 0x100), (PUBLISHED, 8), (PUBLISHED + 0x10, 16), (SCAN_US, 16),
                 (ADJUST, 8), (PRIORITY_TICKS, 0xAC), (PRIORITY_NS, 0xA8)]


def resume_pair(parent, start, end, scope):
    pair = [sort.resume(parent, "step", own, start, end) for own in (False, True)]
    for c in pair:
        c["component_scope"] = scope
        c.pop("startup_callbacks", None)
        c.pop("startup_call", None)
    return pair


def check_policy(cells, report):
    hz = number(cells, clock.RTC, 4)
    assert hz == 24_000_000

    def ticks(ns):
        return ns * hz // 1_000_000_000

    source = cpu.read(cells, PRIORITY_NS, 0xA8)
    thresholds = struct.unpack_from("<3I", source, 0)
    priority = struct.unpack_from("<5Q", source, 0x20)
    latency = struct.unpack_from("<6Q", source, 0x60)
    converted = cpu.read(cells, PRIORITY_TICKS, 0xAC)
    assert struct.unpack_from("<3I", converted, 0) == tuple(map(ticks, thresholds))
    assert struct.unpack_from("<5Q", converted, 0x24) == tuple(map(ticks, priority))
    assert struct.unpack_from("<6Q", converted, 0x64) == tuple(map(ticks, latency))
    assert converted[12:32] == source[12:32]
    assert converted[0x4C:0x64] == source[0x48:0x60]
    assert converted[0x94:0xAC] == source[0x90:0xA8]
    scan = struct.unpack("<2Q", cpu.read(cells, SCAN_US, 16))
    limits = struct.unpack("<2Q", cpu.read(cells, PUBLISHED + 16, 16))
    assert limits == tuple(ticks(us * 1000) for us in scan)
    assert number(cells, ADJUST) == ticks(10_000)
    report.update(rtc_hz=hz, past_deadline_adjustment_ticks=ticks(10_000),
                  thresholds_ticks=list(map(ticks, thresholds)), priority_ticks=list(map(ticks, priority)),
                  latency_tier_ticks=list(map(ticks, latency)), scan_us=scan, scan_ticks=limits)


def run_timer(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    pair = resume_pair(parent, TIMER_CALL, CPU_CALL, "arm_init timer_call_init on CPU6")
    words, ops, cold = clock.bind(
        k, out, [(TIMER_CALL, CPU_CALL), (B + 0x807AB04, B + 0x807AE88)],
        [*TIMER_MUTABLE, (B + 0x708AB5E, 9), (B + 0x700E770, 16)],
        ["osfmk/arm64/sptm/arm_init_sptm.c:725", "osfmk/kern/timer_call.c:109-110,193,222-267,1557-1599",
         "osfmk/arm/rtclock.c:475-497"],
    )
    sequence.fill_mutable(pair, cold, TIMER_MUTABLE)
    tw, td, _ = tunable.bind(k, out / "parser", ())
    target, own, report = sequence.run(out, lib, (words | tw, ops | td, cold), pair)
    cells = memory(own["blocks"])
    trace = target["trace"]
    assert trace.count(B + 0x870136C) == 1 and B + 0x807AE78 in trace and B + 0x807AB8C not in trace
    assert number(cells, PUBLISHED) == QUEUE
    assert struct.unpack("<3Q", cpu.read(cells, QUEUE, 24)) == (QUEUE, QUEUE, 0)
    assert all(number(cells, QUEUE + off) == 2**64 - 1 for off in (0x58, 0x68, 0x70))
    assert number(cells, QUEUE + 0x28) == number(cells, B + 0x700D958)
    assert number(cells, QUEUE + 0x30) == 0x144 and number(cells, QUEUE + 0x98) == 0x11
    event, = [e for e in own["architecture_events"] if e["pc"] == B + 0x807AC1C]
    assert (event["operand"], event["modifier"]) == (B + 0x807AE88, 0x73D8)
    assert (number(cells, QUEUE + 0xD8), number(cells, QUEUE + 0xE0)) == (event["value"], QUEUE)
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"]
    assert own["state"]["origin"][19:30] == pair[1]["origin"][19:30]
    assert own["state"]["cpu"]["x"][19:30] == pair[1]["registers"][19:30]
    report.update(longterm_queue=hex(QUEUE), longterm_threshold="disabled",
                  timer_callback=hex(event["operand"]), returned_to_arm_init=True)
    check_policy(cells, report)
    sequence.finish(out, report)


def run_cpu_prefix(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = resume_pair(parent, CPU_CALL, cache.ENTRY, "cpu_init before the first MIDR read")
    words, ops, cold = arm_cpu.bind(k, out)
    cw, cd, _ = clock.bind(k, out, [(CPU_CALL, PROCESSOR_CALL)], [], ["osfmk/arm64/sptm/arm_init_sptm.c:727"])
    sequence.fill_mutable(pair, cold, arm_cpu.MUTABLE_STORAGE)
    target, own, report = sequence.run(out, lib, (words | cw, ops | cd, cold), pair, missing_register=MIDR)
    cells = memory(own["blocks"])
    data = arm_cpu.CPU
    queue = data + 0x110
    assert target["architecture_events"][-1]["known"] is False
    assert number(cells, arm_cpu.THREAD + 0x1A0) == data
    assert number(cells, data, 2) == 6 and number(cells, data + 4, 4) == 0x0100000C
    assert struct.unpack("<3Q", cpu.read(cells, queue, 24)) == (queue, queue, 0)
    assert struct.unpack("<3Q", cpu.read(cells, queue + 0x28, 24)) == (0x44000000, 0x144, 2**64 - 1)
    assert own["state"]["cpu"]["x"][19] == data
    report.update(cpu_number=6, cpu_data=hex(data), local_queue=hex(queue), missing_register="midr_el1")
    sequence.finish(out, report)


def run_donan(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = resume_pair(parent, MIDR, arm_cpu.AFTER_CACHE, "T8132 P-core model, unknown variant and revision")
    words, ops, cold = arm_cpu.bind(k, out)
    cw, cd, cache_cold = cache.bind(k, out)
    sequence.fill_mutable(pair, cold, arm_cpu.MUTABLE_STORAGE)
    sequence.fill_mutable(pair, cache_cold, cache.MUTABLE_STORAGE)
    # Linux MIDR_CPU_MODEL deliberately omits variant and revision. Use zero
    # for those bits only in this branch. MPIDR supplies the P0 affinity.
    model = (0x61 << 24) | (0xF << 16) | (0x053 << 4)
    affinity = 0x10100
    for c in pair:
        assert "midr_el1" not in c["architecture"] and "mpidr_el1" not in c["architecture"]
        c["architecture"].update(midr_el1=model, mpidr_el1=affinity)
        c["cpu_identity_model"] = dict(
            native_observation=False, midr_model_mask=0xFF0FFFF0, unknown_stepping_bits=0x00F0000F,
            affinity_mask_used=0xFFFF, sources=[M1N1, LINUX + "include/asm/cputype.h#L43-L52",
                LINUX + "include/asm/cputype.h#L166", LINUX + "boot/dts/apple/t8132.dtsi#L126-L182"])
    target, own, report = sequence.run(out, lib, (words | cw, ops | cd, cold | cache_cold), pair,
                                       missing_register=CLIDR)
    cells = memory(own["blocks"])
    assert number(cells, arm_cpu.CPUID, 4) == (model & ~0xF0000) | 0xD0000
    assert struct.unpack("<3I", cpu.read(cells, arm_cpu.MVFP, 12)) == (1, 1, 1)
    assert number(cells, TOPOLOGY + 4, 4) == 10
    rows = number(cells, TOPOLOGY + 0x18)
    matches = [a for mode, pc, a, *_ in target["accesses"] if pc == B + 0x81544A4 and mode == "r"]
    assert matches == [rows + j * 0x78 + 4 for j in range(7)]
    row = rows + 6 * 0x78
    assert number(cells, row + 4, 4) == affinity & 0xFFFF == 0x100
    assert number(cells, row + 0x10, 4) == 2
    assert number(cells, row + 0x18, 4) == 16 << 20
    assert number(cells, cache.BITMAP, 1) == 4
    assert own["state"]["cpu"]["x"][19] == P_SLOT and number(cells, P_SLOT, 4) == 0
    report.update(identity=pair[1]["cpu_identity_model"], model_midr=hex(model), cpuid=hex(number(cells, arm_cpu.CPUID, 4)),
                  linux_p0_affinity=hex(affinity), ipad_phys_id="0x100", topology_probes=len(matches),
                  selected_row=6, cluster_type=2, cache_slot=hex(P_SLOT), missing_register="clidr_el1")
    sequence.finish(out, report)


def cache_profile(l2_ways):
    # Capacity-constrained sensitivity inputs. Only the capacities come
    # from the T8132 DTS. Select line/ways explicitly and leave policy zero.
    line = 128
    geometry = {"0": [128 << 10, 8], "1": [192 << 10, 12], "2": [16 << 20, l2_ways]}
    values = {}
    for selector, (size, ways) in geometry.items():
        sets, remainder = divmod(size, ways * line)
        assert remainder == 0 and 1 <= sets <= 32768
        values[selector] = (sets - 1) << 13 | (ways - 1) << 3 | (line.bit_length() - 5)
    return dict(native_observation=False, source=LINUX + "boot/dts/apple/t8132.dtsi#L126-L182",
                line_bytes=line, policy_bits=0, geometry_bytes_ways=geometry,
                clidr_el1=3 | (4 << 3), ccsidr_el1=values)


def run_cache(k, parent, out, lib, l2_ways):
    if (out / "C-v1/checks.json").exists():
        return
    profile = cache_profile(l2_ways)
    pair = resume_pair(parent, CLIDR, arm_cpu.TAIL, "T8132 capacity projection, software cache geometry")
    words, ops, _ = cache.bind(k, out)
    cw, cd, _ = arm_cpu.bind(k, out)
    for c in pair:
        c["cache_model"] = profile
        c["architecture"].update(clidr_el1=profile["clidr_el1"], ccsidr_el1=profile["ccsidr_el1"])
    target, own, report = sequence.run(out, lib, (words | cw, ops | cd, {}), pair,
                                       missing_register=arm_cpu.AFTER_CACHE)
    cells = memory(own["blocks"])
    selectors = [e["selector"] for e in target["architecture_events"] if "selector" in e]
    assert selectors == [0, 2, 1] and pair[1]["architecture"]["csselr_el1"] == 1
    assert number(cells, cache.BOOT_POINTER) == P_SLOT
    record = struct.unpack("<12I", cpu.read(cells, P_SLOT, 0x30))
    l2 = number(cells, number(cells, TOPOLOGY + 0x18) + 6 * 0x78 + 0x18, 4)
    assert record == (1, 0, 192 << 10, 0, 128 << 10, 0, 4, 128, l2_ways, l2, l2, 128 << 10), record
    colors = number(cells, cache.COLORS, 4)
    assert colors == l2 // l2_ways // 16384
    frame = own["state"]["cpu"]
    assert frame["x"][19] == arm_cpu.CPU and frame["sp"] == pair[1]["sp"] + 0x40
    # RETAB branches to the authenticated address and leaves X30 signed.
    ret = own["architecture_events"][-2]
    assert (ret["kind"], ret["operand"], ret["modifier"], ret["value"]) == (
        18, frame["x"][30], frame["sp"], arm_cpu.AFTER_CACHE)
    report.update(cache_model=profile, selectors=selectors, cache_info=record, colors=colors,
                  missing_register="id_aa64dfr0_el1", returned_from_do_cacheid=True)
    sequence.finish(out, report)


def run_cpu_running(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = resume_pair(parent, arm_cpu.AFTER_CACHE, arm_cpu.TAIL, "cpu_init after do_cacheid, test DFR0")
    words, ops, _ = arm_cpu.bind(k, out)
    # Deliberately distinct field values expose a swap in the two SIMD lanes.
    for c in pair:
        c["architecture"]["id_aa64dfr0_el1"] = (3 << 20) | (5 << 12) | 6
        c["dfr0_model"] = dict(native_observation=False, purpose="exercise asymmetric WRPs and BRPs")
    target, own, report = sequence.run(out, lib, (words, ops, {}), pair)
    cells = memory(own["blocks"])
    data = arm_cpu.CPU
    token = number(memory(pair[1]["blocks"]), data + 0x1D4, 4)
    assert token == 0x50535553 and number(cells, data + 0x1D8, 4) == token
    assert number(cells, data + 0x1D4, 4) == 0
    assert struct.unpack("<2I", cpu.read(cells, arm_cpu.DEBUG, 8)) == (4, 6)
    assert number(cells, data + 8, 4) == 2 and number(cells, data + 12, 4) == 0
    assert all(number(cells, data + off) == 0 for off in (0x288, 0x298, 0x2A8))
    assert number(cells, data + 0x61, 1) == 1
    frame = own["state"]["cpu"]
    assert frame["x"][0] == data and frame["x"][30] == PROCESSOR_CALL
    assert frame["sp"] == pair[1]["sp"] + 0x30 and target["trace"][-1] == B + 0x815310C
    report.update(debug_input=pair[1]["dfr0_model"], watchpoint_pairs=4, breakpoint_pairs=6,
                  cpu_subtype=2, cpu_running=True, previous_sleep_token=hex(token), tail="mt_cpu_up")
    sequence.finish(out, report)


def run_pmc_restore(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = resume_pair(parent, cpu_tail.ENTRY, PROCESSOR_CALL, "mt_cpu_up from live CPU6 counter snapshots")
    words, ops, cold = cpu_tail.bind(k, out)
    sequence.fill_mutable(pair, cold, cpu_tail.MUTABLE_STORAGE)
    _, own, report = sequence.run(out, lib, (words, ops, cold), pair, missing_register=cpu_tail.MODES)
    cells = memory(pair[1]["blocks"])
    snapshots = struct.unpack("<2Q", cpu.read(cells, arm_cpu.CPU + 0x240, 16))
    bank = pair[1]["architecture"]
    assert (bank["pmc0"], bank["pmc1"]) == snapshots
    writes = [e["operand"] for e in own["architecture_events"] if e["kind"] == 32]
    assert writes == list(snapshots)
    report.update(counter_snapshots=snapshots, missing_register="pmcr1_el1")
    sequence.finish(out, report)


def run_cpu_return(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = resume_pair(parent, cpu_tail.MODES, PROCESSOR_CALL, "mt_cpu_up with zero-initialized software PMCRs")
    words, ops, _ = cpu_tail.bind(k, out)
    for c in pair:
        c["pmcr_model"] = dict(native_observation=False, pmcr0_el1=0, pmcr1_el1=0)
        c["architecture"].update(pmcr0_el1=0, pmcr1_el1=0)
    target, own, report = sequence.run(out, lib, (words, ops, {}), pair)
    assert target["trace"].count(cpu_tail.KPC) == 1
    frame = own["state"]["cpu"]
    assert frame["x"][0] == 0 and frame["sp"] == pair[1]["sp"] + 16
    bank = pair[1]["architecture"]
    assert bank["pmcr1_el1"] == bank["pmcr1_el12"] == 0x03030303
    assert bank["pmcr0_el1"] == 0x07003403
    assert own["architecture_events"][-1]["value"] == PROCESSOR_CALL
    report.update(pmcr_model=pair[1]["pmcr_model"], kpc_get_running=frame["x"][0],
                  returned_to_arm_init=True, restored_sp=hex(frame["sp"]))
    sequence.finish(out, report)


def run_processor(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = resume_pair(parent, PROCESSOR_CALL, processor.HANDOFF, "processor_bootstrap and first pset")
    for c in pair:
        c["profile"] = 1  # object_lock_check.original: single-PE CASA transaction
    words, ops, cold = processor.bind(k, out)
    cw, cd, _ = clock.bind(k, out, [(PROCESSOR_CALL, PROCESSOR_CALL + 4)], [],
                           ["osfmk/arm64/sptm/arm_init_sptm.c:729"])
    sequence.fill_mutable(pair, cold, processor.MUTABLE_STORAGE)
    target, own, report = sequence.run(out, lib, (words | cw, ops | cd, cold), pair)
    cells, before = memory(own["blocks"]), memory(pair[1]["blocks"])
    cluster = number(before, processor.BOOT_CLUSTER)
    assert struct.unpack("<2I", cpu.read(before, cluster, 8)) == (1, 2)
    assert number(before, processor.MASTER_CPU, 4) == 6
    assert number(cells, processor.PCORE) == processor.NODE0
    assert number(cells, processor.ECORE) == processor.NODE1
    assert number(cells, processor.PSET_ARRAY + 8) == processor.PSET
    assert number(cells, processor.NODE0 + 0x28) == 2
    assert number(cells, processor.PSET + 0x3D30) == processor.NODE0
    assert number(cells, processor.PSET + 0x3D3C, 4) == 2
    assert number(cells, processor.NODE_LOCK) == 0 and processor.UNLOCK in target["trace"]
    depth = arm_cpu.THREAD + 0x1A8
    assert number(cells, depth, 4) == number(before, depth, 4)
    for queue in processor.QUEUES:
        assert struct.unpack("<2Q", cpu.read(cells, queue, 16)) == (queue, queue)
    assert number(cells, processor.MASTER + 0x28) == processor.PSET
    assert number(cells, processor.MASTER + 0x54, 4) == 6
    frame = own["state"]["cpu"]
    assert frame["x"][:2] == [processor.PSET, 0] and frame["x"][30] == B + 0x8038900
    assert frame["sp"] == pair[1]["sp"] - 0x40
    report.update(master_cpu=6, boot_cluster=1, pset=hex(processor.PSET),
                  global_queues=len(processor.QUEUES), next_call="sched_update_pset_load_average")
    sequence.finish(out, report)


def run_running_timers(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    daif = B + 0x8038A50
    pair = resume_pair(parent, processor.HANDOFF, daif + 4, "scheduler first load and running timers")
    p = processor.MASTER
    mutable = [(p + 0x58, 0x190), (p + 0x5B0, 0x52)]
    words, ops, cold = clock.bind(
        k, out, [(processor.HANDOFF, B + 0x804318C), (B + 0x8043400, B + 0x8043438),
                 (B + 0x8038900, daif + 4)],
        [*mutable, (B + 0x700E7D0, 16)],
        ["osfmk/kern/sched_prim.c:8381-8386", "osfmk/kern/processor.c:261-291"])
    sequence.fill_mutable(pair, cold, mutable)
    target, own, report = sequence.run(out, lib, (words, ops, cold), pair, missing_register=daif)
    cells = memory(own["blocks"])
    assert number(cells, processor.PSET + 0xB0) & number(cells, processor.PSET + 0x60) == 0
    assert B + 0x8043400 in target["trace"] and B + 0x8043434 in target["trace"]
    assert number(cells, p + 0x5B8) == p and number(cells, p + 0x5C0) == 0
    entries = [e for e in own["architecture_events"] if e["kind"] == 30]
    callbacks = [B + 0x80377AC, B + 0x804BC08, B + 0x8126DD0]
    assert [e["operand"] for e in entries] == callbacks
    for i, e in enumerate(entries):
        timer = p + 0x80 + i * 0x78
        assert e["modifier"] == 0x73D8
        assert number(cells, timer + 0x10) == 0x11 and number(cells, timer + 0x30) == 2**64 - 1
        assert struct.unpack("<2Q", cpu.read(cells, timer + 0x50, 16)) == (e["value"], p)
    assert number(cells, p + 0x5B0, 1) == 1
    assert own["state"]["cpu"]["x"][22] == arm_cpu.THREAD
    report.update(available_cpus=0, timer_callbacks=list(map(hex, callbacks)), missing_register="daif")
    sequence.finish(out, report)


def caller_address(k, out, lib, register, start, end):
    """Execute just the last ADRP or ADRP/ADD defining a saved caller register."""
    out.mkdir(parents=True, exist_ok=True)
    if (out / "C-v1/checks.json").exists():
        target = load(out / "step-target.json.gz")
        own = load(out / "C-v1/step-C.json.gz")
    else:
        bound = clock.bind(k, out, [(start, end)], [], ["osfmk/arm64/sptm/arm_init_sptm.c:arm_init"])
        pair = [dict(entry=start, stop_pc=end, registers=[0] * 31, sp=0x7E7F00,
                     initial_q="00" * 512, initial_nzcv=0, known_mask=0, origin=list(range(1, 32)),
                     nzcv_known=False, q_known=False, q_known_mask=0, pauth=pte.PAUTH, architecture={},
                     private_ranges=[], retained_verified_bytes=[], unknown_memory=[], blocks=[],
                     component_scope=f"arm_init X{register} last definition") for _ in range(2)]
        target, own, report = sequence.run(out, lib, bound, pair)
        assert own["state"]["cpu"]["known_mask"] == 1 << register
        assert not target["accesses"] and target["trace"] == list(range(start, end, 4))
        report.update(produced_register=register, address=hex(target["frame"]["x"][register]))
        sequence.finish(out, report)
    return target["frame"]["x"][register], own["state"]["cpu"]["x"][register]


def restore_caller_sources(pair, x20, x21):
    # processor_init saved these values before replacing the live registers
    # with master_processor and pset0. Resolve each actor's own spill bytes.
    tc, cc = pair
    assert tc["sp"] == cc["sp"]
    tags = {a: (origin, offset) for a, origin, offset in cc["unknown_memory"]}
    addresses = [(20, cc["sp"] + 0x20, x20), (21, cc["sp"] + 0x18, x21)]
    for reg, slot, _ in addresses:
        for j in range(8):
            assert tags[slot + j] == (reg + 1, j)
    for actor, c in enumerate(pair):
        cells = memory(c["blocks"])
        c["caller_address_spills"] = []
        for reg, slot, values in addresses:
            old = number(cells, slot)
            cells.update(enumerate(struct.pack("<Q", values[actor]), slot))
            c["caller_address_spills"].append(dict(register=reg, slot=slot, prior=old, value=values[actor]))
        c["blocks"] = cpu.blocks(cells)
    resolved = {slot + j for _, slot, _ in addresses for j in range(8)}
    cc["unknown_memory"] = [tag for tag in cc["unknown_memory"] if tag[0] not in resolved]


def run_publish(k, root, out, lib, x20, x21):
    if (out / "C-v1/checks.json").exists():
        return
    start = B + 0x8038A50
    pair = resume_pair(out.parent / "running-timers", start, PROCESSOR_CALL + 4,
                       "publish master_processor with the mapped AP software DAIF")
    restore_caller_sources(pair, x20, x21)
    mapped = root.parents[2] / "ap/mapped"
    for c, path in zip(pair, ("active-ap-kvtophys-target.json.gz", "C-v1/active-ap-kvtophys-C.json.gz")):
        daif = load(mapped / path)["ap_final"]["daif"]
        assert daif == 0x3C0
        c["architecture"]["daif"] = daif
        c["daif_model"] = dict(native_observation=False, source=str(mapped / path), field="ap_final.daif")
    words, ops, cold = publish.bind(k, out)
    cw, cd, _ = clock.bind(k, out, [(start, start + 4)], [], ["osfmk/kern/processor.c:291-322"])
    sequence.fill_mutable(pair, cold, publish.MUTABLE_STORAGE)
    target, own, report = sequence.run(out, lib, (words | cw, ops | cd, cold), pair)
    cells = memory(own["blocks"])
    pset = processor.PSET
    assert struct.unpack("<3I", cpu.read(cells, pset + 8, 12)) == (6, 6, 1)
    assert all(number(cells, pset + off) == 1 << 6 for off in (0x58, 0x60, 0x68, 0xA0))
    assert number(cells, publish.LIST) == number(cells, publish.TAIL) == processor.MASTER
    assert number(cells, publish.ARRAY + 6 * 8) == processor.MASTER
    assert number(cells, publish.COUNT, 4) == 1
    assert number(cells, publish.LIST_LOCK) == number(cells, arm_cpu.THREAD + 0x1A8, 4) == 0
    frame = own["state"]["cpu"]
    assert frame["sp"] == pair[1]["sp"] + 0x40
    assert frame["x"][20:22] == [x20[1], x21[1]] and own["state"]["origin"][20:22] == [0, 0]
    assert target["frame"]["x"][20:22] == [x20[0], x21[0]]
    report.update(pset_cpus=[6], processor_count=1, processor_array_index=6, returned_to_arm_init=True,
                  restored_addresses=list(map(hex, frame["x"][20:22])), software_daif=hex(daif))
    sequence.finish(out, report)


def run_vm_call(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    pair = resume_pair(parent, PROCESSOR_CALL + 4, B + 0x814FEDC, "arm_init memory policy and arm_vm_init call")
    words, ops, cold = maxmem.bind(k, out)
    sequence.fill_mutable(pair, cold, maxmem.MUTABLE_STORAGE)
    tw, td, _ = tunable.bind(k, out / "parser", ())
    dw, dd, proof = sequence.dispatch.dt.dt.bind(k)
    save(out / "secure-dt.json", proof)
    cw, cd, _ = clock.bind(k, out, [(B + 0x814FB4C, B + 0x814FB60)], [],
                           ["osfmk/arm64/sptm/arm_init_sptm.c:arm_vm_init(xmaxmem, args)"])
    bound = (words | tw | dw | cw, ops | td | dd | cd, cold)
    target, own, report = sequence.run(out, lib, bound, pair)
    cells = memory(own["blocks"])
    trace = target["trace"]
    assert trace.count(B + 0x870136C) == 2 and B + 0x8701AE0 in trace
    assert B + 0x8700A50 in trace and B + 0x8700D6C in trace and B + 0x814FAFC in trace
    args = number(cells, B + 0x7AD5568)
    assert cpu.read(cells, args + 0x6C, 11) == b"cpumask=64\0"
    ticks = number(cells, B + 0xAB81B38)
    assert ticks == 6 * number(cells, clock.RTC, 4) == 144_000_000
    frame = own["state"]["cpu"]
    assert frame["x"][:2] == [0, args] and frame["x"][30] == B + 0x814FB60
    assert frame["sp"] == pair[1]["sp"]
    assert pair[1]["architecture"]["pan"] == 1
    report.update(xmaxmem=0, boot_args=hex(args), xcall_ack_timeout_ticks=ticks,
                  default_lookup="hw.memsize absent", next_call="arm_vm_init")
    sequence.finish(out, report)


def run_vm_entry(k, parent, out, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    start, end = B + 0x814FEDC, B + 0x8150028
    pair = resume_pair(parent, start, end, "arm_vm_init on the restored CPU6 caller stack")
    bound = clock.bind(k, out, [(start, end), (B + 0x8726C8C, B + 0x8726D1C)], [],
                       ["osfmk/arm64/sptm/arm_init_sptm.c:1522-1599", "arm_vm_handoff.c:memory_prefix"])
    target, own, report = sequence.run(out, lib, bound, pair)
    initial, cells = memory(pair[1]["blocks"]), memory(own["blocks"])
    args = pair[1]["registers"][1]
    virt, phys_base, size = struct.unpack("<3Q", cpu.read(initial, args + 8, 24))
    actual = number(initial, args + 0x478)
    aligned_end = (phys_base + size) & ~0x3FFF
    assert number(cells, B + 0x7A64CA0) == virt
    assert number(cells, B + 0x7A93B30) == phys_base
    assert number(cells, B + 0x79D90F0) == size
    assert number(cells, B + 0xAB9BFB0) == number(cells, B + 0x7A93B38) == aligned_end - phys_base
    assert number(cells, B + 0xAB8EDF8) == number(cells, B + 0xABA1328) == actual
    assert number(cells, B + 0x79D9108) == number(cells, B + 0x79D9110) == aligned_end
    assert struct.unpack("<2Q", cpu.read(cells, B + 0x7A64C70, 16)) == (phys_base, aligned_end)
    root_pa = number(initial, B + 0x79D8F70)
    rows = number(initial, B + 0x7AD6478)
    base, va, pages = struct.unpack("<QQI", cpu.read(initial, rows + 24, 20))
    assert base <= root_pa < base + (pages << 14)
    assert number(cells, B + 0x79D90F8) == root_pa
    assert number(cells, B + 0x79D9100) == va + root_pa - base
    assert target["trace"].count(B + 0x8726CCC) == 2 and own["result"]["translation_returns"] == 1
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"] - 0xC0
    report.update(boot_args_memory_bytes=size, rounded_bytes=aligned_end - phys_base,
                  boot_args_actual_bytes=actual, available_end=hex(aligned_end), translation_rows=2,
                  software_root_pa=hex(root_pa), software_root_va=hex(va + root_pa - base))
    sequence.finish(out, report)


def main():
    root, k = clock.arguments()
    out = root / "arm-init"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    sources = [sequence.HERE / "pmap_bootstrap_dt.c", sequence.HERE / "pmap_bootstrap_startup_sequence.c"]
    lib = phys.build_library(co, extra_sources=sources)
    run_timer(k, root / "startup-locks/arm-init-return", out / "timer-call", lib)
    run_cpu_prefix(k, out / "timer-call", out / "cpu-before-midr", lib)
    run_donan(k, out / "cpu-before-midr", out / "donan-p", lib)
    for ways in (16, 8):
        run_cache(k, out / "donan-p", out / f"cache-l2-{ways}way", lib, ways)
    run_cpu_running(k, out / "cache-l2-16way", out / "cpu-running", lib)
    run_pmc_restore(k, out / "cpu-running", out / "pmc-restore", lib)
    run_cpu_return(k, out / "pmc-restore", out / "cpu-return", lib)
    run_processor(k, out / "cpu-return", out / "processor", lib)
    run_running_timers(k, out / "processor", out / "running-timers", lib)
    x20 = caller_address(k, out / "caller-x20", lib, 20, B + 0x814F86C, B + 0x814F870)
    x21 = caller_address(k, out / "caller-x21", lib, 21, B + 0x814F75C, B + 0x814F764)
    run_publish(k, root, out / "processor-return", lib, x20, x21)
    run_vm_call(k, out / "processor-return", out / "vm-call", lib)
    run_vm_entry(k, out / "vm-call", out / "vm-entry", lib)


if __name__ == "__main__":
    main()
