"""Offline field reader and ctypes ABI; compare retained ordinary bytes only.

bind()/consume() accept fresh vm_monitor_slot[10] and a vm_monitor_read callback,
including vm_monitor_published_read. main() loads retained target/C snapshots;
it executes no producer, old check, instruction fragment or register action.
"""
from contextlib import closing
import ctypes as C
import json
from pathlib import Path
import subprocess
import tempfile

from monitor_boot_cpu import PhysicalView, source
from monitor_physical_slots_check import Slot

HERE = Path(__file__).resolve().parent
OUT = source.handoff.LIVE / "monitor-slot-fields" / "compact.json"
U, P, I = C.c_uint64, C.c_void_p, C.c_uint
OFFSETS = (0x410, 0x438, 0x440, 0xdc0, 0xdc8)
WIDTHS = (1, 1, 8, 8, 2)
NAMES = ("byte410", "byte438", "word440", "affinity", "ordinal")
SOURCES = {1: "snapshot", 2: "initializer", 4: "registration", 8: "current_store"}
MEANINGS = {0: "unknown", 1: "registered_affinity", 2: "registration_ordinal"}
PCS = {0x89d9c: (0, 2), 0x89da0: (1, 2), 0x72fa4: (3, 4),
       0x72fa0: (4, 4), 0x75db0: (0, 8), 0x75de4: (1, 8), 0x75dc8: (2, 8)}


class Field(C.Structure):
    _fields_ = [(n, U) for n in ("value", "physical", "evidence_pc")] + [
        (n, I) for n in ("source", "evidence", "meaning", "readable")]


class Row(C.Structure):
    _fields_ = [("record", U), ("fields", Field * 5)]


class Evidence(C.Structure):
    _fields_ = [(n, U) for n in ("slot", "field", "pc", "physical", "value")] + [("source", I)]


class Result(C.Structure):
    _fields_ = [(n, U) for n in ("completed", "fields_read", "reads", "bytes", "missing", "width",
                                "failed_slot", "failed_field", "evidence_used")] + [
        ("status", I), ("memory_status", I)]


def bind(lib):
    fn = lib.vm_monitor_slot_fields
    fn.argtypes = [source.MonitorRead, P, U, U, U, C.POINTER(Slot), C.c_size_t,
                   C.POINTER(Evidence), C.c_size_t, C.POINTER(Row), C.c_size_t, C.POINTER(Result)]
    fn.restype = C.c_int
    return fn


def consume(lib, physical, context, count_pa, rows_pa, base, slots, evidence=()):
    """Use caller-owned generated slots, retain callback/view lifetimes for this call.

    An evidence-free call still reads all five fields and leaves every meaning
    unknown. The C header defines source proof requirements and partial outputs.
    """
    proof = (Evidence * len(evidence))(*evidence)
    rows, result = (Row * 10)(), Result()
    rc = bind(lib)(physical, context, count_pa, rows_pa, base, slots, len(slots),
                   proof, len(proof), rows, len(rows), C.byref(result))
    assert rc == result.status
    return result, rows


def retained_slots(phase):
    # Accepted existing decoded publication, not a rerun of the slot checker.
    saved = source.load(source.handoff.LIVE / "monitor-physical-slots/checks.json")["phases"][phase]
    assert saved["status"] == "PASS_COMPLETE" and len(saved["decoded"]) == 10
    return (Slot * 10)(*(Slot(*(int(row[n], 16) for n, _ in Slot._fields_))
                        for row in saved["decoded"]))


def ordinary(path, actor, base, slots, allowed):
    """Extract just the supported retired normal stores; discard all other data."""
    suffix = "target.json.gz" if actor == "target" else "C-v1/C.json.gz"
    saved = source.load(path / suffix)
    result = []
    for access, translated in zip(saved["accesses"], saved["translated_accesses"], strict=True):
        mode, pc, address, width, encoded = access
        if mode != "w" or pc - base not in allowed:
            continue
        assert (mode, pc, address, width) == tuple(translated[n] for n in ("mode", "pc", "VA", "bytes"))
        f, origin = PCS[pc - base]
        raw = bytes.fromhex(encoded)
        assert width == WIDTHS[f] == len(raw), "incomplete ordinary field store"
        selected = [i for i, slot in enumerate(slots) if address == slot.record + OFFSETS[f]]
        assert len(selected) == 1, "ordinary store outside the supplied slot records"
        result.append((Evidence(selected[0], f, pc, translated["PA"], int.from_bytes(raw, "little"), origin), raw))
    assert len(result) == len(allowed), "missing ordinary field-store evidence"
    return result


def render(rows):
    return [dict(slot=i, fields={NAMES[f]: dict(value=v.value, readable=bool(v.readable),
                   source=SOURCES[v.source], evidence=[name for bit, name in SOURCES.items() if v.evidence & bit],
                   meaning=MEANINGS[v.meaning]) for f, v in enumerate(row.fields)})
            for i, row in enumerate(rows)]


def inspect(lib, phase, actor, negative=False):
    root = source.ROOT if phase == "constructor" else source.EXIT / "exit"
    case = source.load(root / "input.json.gz")
    base = case["barrier_image_base"]
    predecessor = case["constructor_ABI"] if phase == "constructor" else case["boot_entry_file_ABI_input"]
    parent = Path(predecessor["parent"]).parents[2]
    slots = retained_slots("constructor" if phase == "constructor" else "exit")
    initial = ordinary(parent / "cpu/lookup/reservation/permissions/serial-cpu/cpu-init",
                       actor, base, slots, {0x89d9c, 0x89da0})
    registered = ordinary(parent / "cpu/lookup", actor, base, slots, {0x72fa0, 0x72fa4})
    current_path = source.ROOT / "tail/return" if phase == "constructor" else root
    current = ordinary(current_path, actor, base, slots, {0x75db0, 0x75dc8, 0x75de4})
    # These three writes are the accepted CPU0 observation. Preserve that fact
    # as input; attribution for the other nine slots requires separate evidence.
    assert {e.slot for e, _ in initial + registered + current} == {0}
    evidence = [e for e, _ in initial + registered + current]
    reader, options, _ = source.install("constructor" if phase == "constructor" else "exit", actor)
    with closing(reader):
        hole = None
        short = False
        failed = []

        @source.MonitorRead
        def physical(_, address, output, width):
            try:
                raw = reader.read(address, width)
                if hole is not None and address <= hole < address + width:
                    if not short:
                        return 0
                    raw = raw[:-1]
                if len(raw) != width:
                    failed.append("short_read")
                    return 0
                C.memmove(output, raw, width)
                return 1
            except Exception:
                failed.append("absent_bytes")
                return 0

        def run(proof=evidence, supplied=slots):
            return consume(lib, physical, None, options.count_pa, options.rows_pa, base, supplied, proof)

        baseline = None
        if phase == "constructor":
            before, rows = run([e for e, _ in initial + registered])
            assert before.status == 0 and before.fields_read == 50 and not failed
            assert [v.value for v in rows[0].fields[:3]] == [0, 0, 0]
            assert [v.source for v in rows[0].fields[:3]] == [2, 2, 1]
            baseline = dict(cpu0_values=[v.value for v in rows[0].fields[:3]],
                            cpu0_sources=[SOURCES[v.source] for v in rows[0].fields[:3]])
            # Apply exactly the three saved ordinary stores, without executing
            # the constructor or its architecture input provider.
            for e, raw in current:
                reader.write(e.physical, raw)

        view = PhysicalView(reader, options)
        expected = [[int.from_bytes(view.read(slot.record + off, width), "little")
                     for off, width in zip(OFFSETS, WIDTHS, strict=True)] for slot in slots]
        result, rows = run()
        assert result.status == result.memory_status == 0 and not failed
        assert result.completed == 10 and result.fields_read == 50 and result.bytes == 200
        assert result.evidence_used == 7
        assert [[v.value for v in row.fields] for row in rows] == expected
        assert [v.value for v in rows[0].fields[:3]] == [4, 5, 0]
        assert [v.source for v in rows[0].fields] == [8, 8, 8, 4, 4]
        assert [v.evidence for v in rows[0].fields] == [10, 10, 8, 4, 4]
        assert [v.meaning for v in rows[0].fields] == [0, 0, 0, 1, 2]
        for row in rows[1:]:
            assert all(v.readable and v.source == 1 and not v.evidence and not v.meaning for v in row.fields)
        report = dict(status="PASS", slots=render(rows), initialized_before_current=baseline,
                      ordinary_evidence_stores=7, bytes_read=result.bytes,
                      translated_field_reads=result.reads, semantics_of_410_438_440="unknown",
                      ordinary_evidence=[str((path / ("target.json.gz" if actor == "target" else "C-v1/C.json.gz"))
                                             .relative_to(source.handoff.Q)) for path in (
                          parent / "cpu/lookup/reservation/permissions/serial-cpu/cpu-init",
                          parent / "cpu/lookup", current_path)])
        negatives = {}
        if negative:
            unproven, unproven_rows = run([])
            assert unproven.status == 0 and all(v.source == 1 and not v.meaning
                for row in unproven_rows for v in row.fields)
            negatives["no_proof"] = "all 50 readable values have unknown meaning"
            for f, width in enumerate(WIDTHS):
                address = view.locate(slots[9].record + OFFSETS[f], width)
                hole = address + width - 1
                for short in (False, True):
                    failed.clear()
                    bad, partial = run()
                    assert (bad.status, bad.memory_status, bad.missing, bad.width,
                            bad.completed, bad.failed_slot, bad.failed_field) == (3, 1, address, width, 9, 9, f)
                    assert not partial[9].fields[f].readable and not partial[9].fields[f].source
                    if short:
                        assert failed == ["short_read"]
            hole, short = None, False
            failed.clear()
            negatives["missing_or_short_last_byte"] = "all five field widths rejected with exact physical dependency"
            stale, _ = run([e for e, _ in initial + registered])
            assert stale.status == 4
            negatives["stale_initializer"] = "rejected when contradicted by current bytes"
            clone = Evidence.from_buffer_copy(evidence[-1])
            clone.physical += 1
            mismatch, _ = run([*evidence[:-1], clone])
            assert mismatch.status == 4
            clone = Evidence.from_buffer_copy(evidence[-1])
            clone.pc += 4
            unsupported, _ = run([*evidence[:-1], clone])
            assert unsupported.status == 4
            negatives["wrong_physical_or_pc"] = "rejected"
            wrong_count, _ = run([], (Slot * 9)(*slots[:9]))
            assert wrong_count.status == 1
            negatives["nine_slots"] = "rejected"
        return report, negatives


def main():
    phases, negatives = {}, {}
    with tempfile.TemporaryDirectory(prefix="monitor-slot-fields-") as tmp:
        library = Path(tmp) / "fields.so"
        subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                        str(HERE / "monitor_slot_fields.c"), str(HERE / "monitor_regions.c"),
                        "-o", str(library)], check=True)
        lib = C.CDLL(str(library))
        for phase in ("constructor", "handoff"):
            actors = {}
            for actor in ("target", "C"):
                actors[actor], probe = inspect(lib, phase, actor, negative=phase == "constructor" and actor == "target")
                negatives.update(probe)
            assert actors["target"]["slots"] == actors["C"]["slots"]
            phases[phase] = actors
    compact = dict(status="PASS_MONITOR_SLOT_FIELDS", phases=phases, negatives=negatives,
                   prior_checks_executed=0, producer_instructions_executed=0,
                   input_boundary="Exactly 10 caller-owned published slots; complete-width ordinary physical bytes and saved region rows. "
                       "Optional chronological evidence must share the snapshot lineage. Missing bytes fail; no padding is supplied.",
                   interpretation="CPU0 has three observed current-record stores. Other slot values retain snapshot provenance. "
                       "Initializer zeros and static waiting declarations are not CPU-online evidence. "
                       "The meanings of +410/+438/+440 remain unknown; only CPU0 has explicit registration evidence here.",
                   c_interface="monitor_slot_fields.h: vm_monitor_slot_fields", ctypes_interface="monitor_slot_fields_check.py: bind/consume",
                   compile_units=["monitor_slot_fields.c", "monitor_regions.c"])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(compact, indent=2) + "\n")
    print(compact["status"], "2 phases x target/C; 10 slots x 5 fields; 10 missing/short-byte probes")


if __name__ == "__main__":
    main()
