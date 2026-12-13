"""Continue live arm_init through its first early debug event, keeping the counter boundary."""

from __future__ import annotations

import struct

import pmap_bootstrap_arm_cache as cache
import pmap_bootstrap_arm_cpu as arm_cpu
import pmap_bootstrap_arm_cpu_tail as cpu_tail
import pmap_bootstrap_arm_processor as processor
import pmap_bootstrap_arm_processor_publish as publish
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, compressed, cpu, group, load, memory, phys, pte, save

BEGIN, DISPATCH = clock.RETURN, B + 0x814FAB0
COUNTER, TPIDR = B + 0x841B9AC, B + 0x841B974
INDEX, RECORD = B + 0x7A78DB0, B + 0xAC10000
SAMPLE = 0x100000  # research/xnu_trace/check.py, first explicit software timestamp
LABEL = b"kernel_startup_bootstrap"
REGISTERS = {
    **arm_cpu.REGISTERS,
    **cpu_tail.READS,
    **processor.REGISTERS,
    **publish.REGISTERS,
    B + 0x8038A4C: (0xD538D096, "tpidr_el1"),
    B + 0x8038A50: (0xD53B4228, "daif"),
    **cache.REGISTERS,
    TPIDR: (0xD538D089, "tpidr_el1"),
    B + 0x872CE20: (0xD538D089, "tpidr_el1"),
    B + 0x8730A04: (0xD538D088, "tpidr_el1"),
    COUNTER: (0xD53BE0CC, "cntvctss_el0"),
}


TRACE_SPANS = [
    (B + 0x8126370, B + 0x8126400),
    (B + 0x7FC6820, B + 0x7FC68C0),
    (B + 0x7FC0A50, B + 0x7FC0B2C),
    (B + 0x7FC0C80, B + 0x7FC0D28),
    (B + 0x841B92C, B + 0x841B9E8),
]


def bind(k, out):
    spans = [(BEGIN, DISPATCH), *TRACE_SPANS]
    storage = [(B + 0x705B560, 32), (INDEX - 4, 1), (INDEX, 5), (RECORD, 64)]
    return clock.bind(
        k,
        out,
        spans,
        storage,
        [
            "osfmk/arm64/sptm/arm_init_sptm.c:715-719",
            "bsd/kern/kdebug.c:856",
            "research/xnu_trace/check.py:32 (software timestamp)",
        ],
    )


def inputs(parent, own, cold, continuation):
    prefix = parent / "C-v1" if own else parent
    c = load(prefix / ("own-input.json.gz" if own else "input.json.gz"))
    stem = "trace" if continuation else "timebase"
    saved = load(prefix / (stem + ("-C.json.gz" if own else "-target.json.gz")))
    if continuation:
        assert saved["strict"] == [[3, COUNTER, REGISTERS[COUNTER][0], 0]]
        clock.resume(c, saved, own, COUNTER, DISPATCH)
        c["sample"] = SAMPLE
        c["retained_verified_bytes"] = sorted(
            {a + j for mode, pc, a, n, *_ in saved["accesses"] if mode == "w" for j in range(n)}
        )
    else:
        clock.resume(c, saved, own, BEGIN, DISPATCH)
        cells = memory(c["blocks"])
        clock.add_storage(cells, cold)
        clock.add_stack(c, cells, c["sp"] - 0x70, c["sp"])
        c["blocks"] = cpu.blocks(cells)
        assert "cntvctss_el0" not in c["architecture"]
    c["component_scope"] = "arm_init early trace, same thread caller"
    return c


def sysread(c, pc, word, events):
    expected, name = REGISTERS[pc]
    assert word == expected
    bank = c["architecture"]
    if name == "cntvctss_el0":
        used = any(e["pc"] == COUNTER and e["known"] for e in events)
        value = None if used else c.get("sample")
    elif name == "ccsidr_el1":
        assert events[-1]["kind"] == 33 and events[-1]["pc"] == pc - 4
        value = bank.get(name, {}).get(str(bank["csselr_el1"]))
    else:
        value = bank.get(name)
    event = dict(kind=8, pc=pc, operand=word, known=value is not None)
    if name == "ccsidr_el1":
        event["selector"] = bank["csselr_el1"]
    if value is not None:
        event["value"] = value
    events.append(event)
    return value


def original(c, words, decoded):
    def step(machine, pc, op, word, events):
        assert op == "mrs"
        value = sysread(c, pc, word, events)
        if value is None:
            return False
        machine.reg_write(pte.data.raw_oracle.GPR[word & 31], value)
        return True

    return group.original(c, words, decoded, system=step)


def action(machine, c, words, events, kind, pc, operand, output):
    if kind == 8:
        value = sysread(c, pc, operand, events)
        if value is None:
            return 0
        output[0] = value
        return 1
    return clock.action(machine, c, words, events, kind, pc, operand, output)


def run(parent, out, bound, lib, continuation):
    words, decoded, cold = bound
    co = out / "C-v1"
    co.mkdir(exist_ok=True, parents=True)
    if (co / "checks.json").exists():
        return load(co / "checks.json")
    tc, cc = [inputs(parent, side, cold, continuation) for side in (False, True)]
    target_path = out / "trace-target.json.gz"
    if not target_path.exists():
        compressed(out / "input.json.gz", tc)
        target = original(tc, words, decoded)
        expected = DISPATCH if continuation else COUNTER
        assert target["stop"] == expected and target["status"] == (0 if continuation else 3), (
            hex(target["stop"]),
            target["strict"],
            target["pending"][:1],
        )
        compressed(target_path, dict(target, architecture=tc["architecture"]))
    assert load(out / "input.json.gz") == tc
    target = load(target_path)
    compressed(co / "own-input.json.gz", cc)
    own = phys.reference(lib, cc, words, system_action=action)
    compressed(co / "trace-C.json.gz", dict(own, architecture=cc["architecture"]))
    report = phys.compare_state(cc, target, own, co / "difference.json")
    cells = memory(own["blocks"])
    record = cpu.read(cells, RECORD, 64)
    index = int.from_bytes(cpu.read(cells, INDEX, 4), "little")
    assert struct.unpack_from("<I", record, 48)[0] == 0x07020010
    assert cpu.read(cells, cc["sp"] + 0x40, 32) == LABEL.ljust(32, b"\0")
    assert own["state"]["cpu"]["sp"] == cc["sp"]
    if continuation:
        assert index == 1 and record[8:48] == LABEL.ljust(40, b"\0")
        offset = int.from_bytes(cpu.read(cells, cpu.CPU + 0x50, 8), "little")
        assert int.from_bytes(record[:8], "little") == SAMPLE + offset
    else:
        assert index == 0 and not any(record[:48])
        assert own["strict"] == [[3, COUNTER, REGISTERS[COUNTER][0], 0]]
        assert own["state"]["cpu"]["x"][9] == cpu.THREAD
    report.update(
        entry=hex(cc["entry"]),
        stop=hex(target["stop"]),
        actions=len(own["architecture_events"]),
        counter_sample=cc.get("sample"),
        debug_id=hex(0x07020010),
        index=index,
        timestamp=int.from_bytes(record[:8], "little") if continuation else None,
        software_counter=continuation,
        native_boot_admission=False,
    )
    save(co / "checks.json", report)
    print(
        out.name,
        report["status"],
        report["new_original_words"],
        report["ordered_accesses"],
        report["stop"],
        "index",
        index,
    )


def main():
    root, k = clock.arguments()
    parent = root / "timebase" / "ten-running6-arm-io"
    out = parent / "early-trace"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    bound = bind(k, out)
    lib = phys.build_library(co)
    run(parent, out, bound, lib, False)
    run(out, out / "software-counter", bound, lib, True)


if __name__ == "__main__":
    main()
