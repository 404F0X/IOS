"""Continue the live kernel UUID snprintf, output callback and panic_init return."""

from __future__ import annotations

import struct
import uuid
from pathlib import Path

import pmap_bootstrap_startup_dispatch_check as dispatch
import pmap_bootstrap_startup_qsort as mapped
import pmap_bootstrap_startup_sequence_check as sequence
import pmap_bootstrap_startup_sort_check as sort
import pmap_bootstrap_startup_tunable as tunable
import pmap_bootstrap_timebase_check as clock
from pmap_bootstrap_cpu_selection_check import B, compressed, cpu, load, memory, phys, save
from pmap_bootstrap_startup_uuid import FORMAT, STOP, UUID_SLOT, UUID_STRING

PRINT, PUT = B + 0x8036178, B + 0x84979F8
AFTER, PANIC_RETURN = B + 0x84979DC, B + 0x872CF1C
GUARD, TRUNCATE = B + 0xAB4D000, B + 0xAB51E58
DEBUG, REQUESTED = B + 0x7AD5578, B + 0x79C84B8
JUMP_TABLES = B + 0x8036F18
READ_ONLY = [(FORMAT, 69), (JUMP_TABLES, (14 + 38 + 121) * 4),
             (B + 0x704F6AE, 32), (B + 0x7029810, 16), (TRUNCATE, 4)]


class PrintBus(mapped.Bus):
    callback = PUT, 0xAE56
    saved_pairs = (range(PRINT + 8, PRINT + 32, 4), range(B + 0x8036EF4, B + 0x8036F0C, 4))

    def external_memory(self, mode, address, size):
        end = address + size
        if self.sp + 16 <= address and end <= self.sp + 32:
            return True
        if mode == "w":
            return UUID_STRING <= address and end <= UUID_STRING + 36 and self.pc == PUT + 28
        if self.sp + 0x30 <= address and end <= self.sp + 0xB0:
            return True
        return any(a <= address and end <= a + n for a, n in [*READ_ONLY, (GUARD, 8)])


def format_bytes(cells):
    addr = int.from_bytes(cpu.read(cells, UUID_SLOT, 8), "little")
    raw = cpu.read(cells, addr, 16)
    return str(uuid.UUID(bytes=raw)).upper().encode("ascii")


def prepare(parent, out, k, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(exist_ok=True)
    bound = clock.bind(k, out, [(STOP, AFTER)], [], ["bsd/kern/subr_prf.c:469-509"])
    pair, _ = sequence.inputs(parent, STOP, PRINT, 192, 192)
    _, own, report = sequence.run(out, lib, bound, pair)
    frame = own["state"]["cpu"]
    sp = frame["sp"]
    assert sp == pair[1]["sp"] - 0x30
    event = own["architecture_events"][-1]
    assert (event["operand"], event["modifier"]) == (PUT, 0xAE56)
    assert frame["x"][:6] == [FORMAT, sp + 0x30, event["value"], sp + 0x10, 10, 0]
    assert frame["x"][30] == AFTER
    cells = memory(own["blocks"])
    assert struct.unpack("<QQQ", cpu.read(cells, sp + 8, 24)) == (sp + 0x30, UUID_STRING, 37)
    report.update(capacity=37, variadic_pointer=hex(sp + 0x30), putc=hex(PUT))
    sequence.finish(out, report)


def format_body(parent, out, k, directory):
    co = out / "C-v1"
    if (co / "checks.json").exists():
        return
    co.mkdir(exist_ok=True, parents=True)
    span = {"doprnt": (PRINT, JUMP_TABLES), "snprintf_putc": (PUT, PUT + 48)}
    words, ops = mapped.bind_functions(k, directory, co, span)
    _, _, cold = clock.bind(k, out, [], [*READ_ONLY, (UUID_STRING, 37)],
                            ["bsd/kern/subr_prf.c:469-509", "libkern/uuid/uuid.c:178-193"])
    assert cpu.read(cold, TRUNCATE, 4) == bytes(4)
    tc, cc = sequence.inputs(parent, PRINT, AFTER, 192, 192)[0]
    for c in (tc, cc):
        cells = memory(c["blocks"])
        clock.add_storage(cells, cold)
        c["blocks"] = cpu.blocks(cells)
    path = out / "step-target.json.gz"
    if not path.exists():
        compressed(out / "input.json.gz", tc)
        target = mapped.original(tc, words, ops, bus_type=PrintBus)
        compressed(path, target)
        print("formatter guest", target["instructions"], len(target["accesses"]))
    else:
        assert load(out / "input.json.gz") == tc
        target = load(path)
    compressed(co / "own-input.json.gz", cc)
    so = mapped.build(directory, co)
    own = mapped.reference(cc, ops, so, bus_type=PrintBus)
    compressed(co / "step-C.json.gz", own)
    assert target["trace"] == own["trace"] and target["trace"].count(PUT) == 36
    report = phys.compare_state(cc, target, own, co / "difference.json", target_input=tc)
    cells = memory(own["blocks"])
    expected = format_bytes(memory(cc["blocks"]))
    writes = [(address, width, raw) for mode, pc, address, width, raw, _ in own["accesses"]
              if mode == "w" and pc == PUT + 28]
    assert writes == [(UUID_STRING + j, 1, expected[j:j+1].hex()) for j in range(36)]
    assert cpu.read(cells, UUID_STRING, 36) == expected
    assert struct.unpack("<QQ", cpu.read(cells, cc["sp"] + 16, 16)) == (UUID_STRING + 36, 1)
    assert own["state"]["cpu"]["x"][0] == 36
    report.update(putc_calls=len(writes), callback_pc=hex(PUT), characters=expected.decode(),
                  stop=hex(AFTER), capacity_left=1, native_boot_admission=False)
    sequence.finish(out, report)


def finish_format(parent, out, k, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(exist_ok=True)
    bound = clock.bind(
        k, out, [(AFTER, PUT), (B + 0x85CB654, B + 0x85CB660)], [],
        ["bsd/kern/subr_prf.c:469-509", "libkern/uuid/uuid.c:178-193"],
    )
    pair, _ = sequence.inputs(parent, AFTER, PANIC_RETURN, 192, 192)
    _, own, report = sequence.run(out, lib, bound, pair)
    cells = memory(own["blocks"])
    expected = format_bytes(cells) + b"\0"
    assert cpu.read(cells, UUID_STRING, 37) == expected
    writes = [row for row in own["accesses"] if row[0] == "w"]
    assert writes == [["w", B + 0x84979E8, UUID_STRING + 36, 1, "00", 0]]
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"] + 0xC0
    report.update(formatted_uuid=expected[:-1].decode(), terminated_at=hex(UUID_STRING + 36))
    sequence.finish(out, report)


def finish_callback(parent, out, root, k, lib):
    if (out / "C-v1/checks.json").exists():
        return
    out.mkdir(exist_ok=True)
    # The earlier FIRST-rank debug tunable already scanned this command
    # line. Its declaration is still cold because the key did not match.
    recorded = root / "startup-dispatch/records-6-51"
    specs = load(recorded / "tunable-source.json")["specs"]
    debug = next(spec for spec in specs if spec["variable"] == DEBUG)
    assert debug["name"] == "debug" and debug["width"] == 4
    words, decoded, cold = clock.bind(
        k, out, [(PANIC_RETURN, B + 0x872CFAC), (dispatch.RETURN, B + 0x8730D00)],
        [(DEBUG, 4), (REQUESTED, 4), (B + 0x7047265, 15)],
        ["osfmk/kern/debug.c:348,399-452", "osfmk/kern/startup.c:288-300"],
    )
    tw, td, _ = tunable.bind(k, out / "parser", ())
    pair, _ = sequence.inputs(parent, PANIC_RETURN, dispatch.HEAD, 192, 192)
    for c in pair:
        cells = memory(c["blocks"])
        assert cpu.read(cells, dispatch.TABLE + 49 * 24 + 16, 8) == struct.pack("<Q", debug["address"])
        assert cpu.read(cells, debug["address"] + 8, 8) == struct.pack("<Q", DEBUG)
        assert cpu.read(cells, debug["name_address"], 6) == b"debug\0"
    bound = words | tw, decoded | td, cold
    target, own, report = sequence.run(out, lib, bound, pair)
    cells = memory(own["blocks"])
    cursor = int.from_bytes(cpu.read(cells, dispatch.CURSOR, 8), "little")
    assert cursor == dispatch.TABLE + 192 * 24
    assert target["trace"][-4:] == [B + 0x872CFA4, dispatch.RETURN, B + 0x8730CF8, B + 0x8730CFC]
    assert cpu.read(cells, DEBUG, 4) == cpu.read(cells, REQUESTED, 4) == bytes(4)
    assert cpu.read(cells, UUID_STRING, 37) == format_bytes(cells) + b"\0"
    assert own["state"]["cpu"]["sp"] == pair[1]["sp"] + 0x70
    report.update(callback_returned=True, cursor=hex(cursor), completed=192, debug_tunable_record=50)
    sequence.finish(out, report)


def main():
    root, k = clock.arguments()
    q = next(p.parent for p in root.parents if p.name == "pmap-bootstrap-defaults")
    parent = root / "startup-sequence/record-192-uuid"
    out = root / "startup-format"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    sources = [Path(__file__).with_name(name) for name in (
        "pmap_bootstrap_dt.c", "pmap_bootstrap_startup_sequence.c"
    )]
    lib = phys.build_library(co, extra_sources=sources)
    prepare(parent, out / "snprintf", k, lib)
    format_body(out / "snprintf", out / "doprnt", k, q / "typed-data-heap-init/map")
    finish_format(out / "doprnt", out / "terminated", k, lib)
    finish_callback(out / "terminated", out / "record-192-advance", root, k, lib)


if __name__ == "__main__":
    main()
