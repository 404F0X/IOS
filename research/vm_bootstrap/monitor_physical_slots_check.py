"""New physical-only composition over three retained SPTM publication images.

No previous producer/check is executed. Each actor installs its own saved
physical overlays via monitor_start_check.install(), including saved caller
stores where that snapshot requires them. No record content is fabricated.
"""
from contextlib import closing
import ctypes as C
from importlib import metadata
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "txm_log"))
import monitor_start_check as source

OUT = source.handoff.LIVE / "monitor-physical-slots"
U = C.c_uint64


class Slot(C.Structure):
    _fields_ = [(name, U) for name in ("record", "stack", "monitor_sp", "context")]


class Result(C.Structure):
    _fields_ = [(name, U) for name in (
        "regions", "table", "count", "completed", "reads", "bytes", "missing", "width",
        "last_address", "last_value")] + [("stage", C.c_uint), ("memory_status", C.c_uint),
                                           ("component_status", C.c_int)]


class Hole(Exception):
    def __init__(self, address, width, kind):
        self.address, self.width, self.kind = address, width, kind


def independent(reader, options):
    """Independent Python wire decode with the same one-region read rule."""
    physical_reads, virtual_reads = [], []

    def physical(address, width):
        try:
            raw = reader.read(address, width)
            if len(raw) != width:
                raise KeyError("short physical read")
        except Exception:
            raise Hole(address, width, 1) from None
        physical_reads.append((address, width))
        return raw

    count, = struct.unpack("<I", physical(options.count_pa, 4))
    rows = [struct.unpack("<QQI", physical(options.rows_pa + i * 24, 20)) for i in range(count)]

    def locate(address, width):
        candidates = [pa + address - va for pa, va, pages in rows
                      if va and va <= address and address + width <= va + pages * 0x4000]
        if len(candidates) != 1:
            raise Hole(address, width, 2 if not candidates else 3)
        return candidates[0]

    def read(address, width):
        data = physical(locate(address, width), width)
        virtual_reads.append((address, width))
        return data

    table, declared = struct.unpack("<QI", read(options.args + 0x150, 12))
    decoded = []
    last_address = last_value = 0
    status = memory_status = missing = width = 0
    try:
        for index in range(declared):
            last_address = table + index * 8
            last_value, = struct.unpack("<Q", read(last_address, 8))
            if last_value < 0x438:
                status = -2
                break
            entry = last_value
            values = []
            for at in (entry - 24, entry - 16, entry - 8):
                last_address = at
                last_value, = struct.unpack("<Q", read(at, 8))
                values.append(last_value)
            decoded.append(dict(index=index, record=hex(entry - 0x438),
                                **dict(zip(("stack", "monitor_sp", "context"), map(hex, values)))))
    except Hole as hole:
        status, memory_status, missing, width = -2, hole.kind, hole.address, hole.width
        last_value = 0
    return dict(regions=count, table=table, count=declared, rows=decoded,
                status=status, memory_status=memory_status, missing=missing, width=width,
                last_address=last_address, last_value=last_value,
                physical_reads=physical_reads, virtual_reads=virtual_reads, locate=locate)


def execute(fn, reader, options, withheld=None):
    accesses, failures = [], []

    @source.MonitorRead
    def physical(_, address, out, width):
        try:
            if withheld is not None and address < withheld + 8 and withheld < address + width:
                raise KeyError("explicit negative input: omitted table word")
            raw = reader.read(address, width)
            if len(raw) != width:
                raise KeyError("short physical read")
            C.memmove(out, raw, width)
            accesses.append((address, width))
            return 1
        except Exception as error:
            failures.append(dict(address=hex(address), width=width, kind=type(error).__name__))
            return 0

    slots = (Slot * 32)()
    result = Result()
    status = fn(physical, None, options.count_pa, options.rows_pa, options.args,
                slots, len(slots), C.byref(result))
    assert status == result.component_status
    decoded = [dict(index=index, **{name: hex(getattr(slots[index], name)) for name, _ in Slot._fields_})
               for index in range(result.completed)]
    return result, decoded, accesses, failures


def compare(fn, phase, actor, old_slots):
    reader, options, retired = source.install(phase, actor)
    with closing(reader):
        expected = independent(reader, options)
        result, decoded, accesses, failures = execute(fn, reader, options)
        assert decoded == expected["rows"]
        assert accesses == expected["physical_reads"], (phase, actor, "physical reads")
        assert (result.component_status, result.memory_status, result.missing, result.width) == tuple(
            expected[name] for name in ("status", "memory_status", "missing", "width"))
        assert (result.regions, result.table, result.count, result.completed) == (
            expected["regions"], expected["table"], expected["count"], len(decoded))
        assert (result.last_address, result.last_value) == (expected["last_address"], expected["last_value"])
        assert (result.reads, result.bytes) == (
            len(expected["virtual_reads"]), sum(width for _, width in expected["virtual_reads"]))
        assert result.reads + result.regions + 1 == len(accesses)
        if phase == "caller":
            assert not result.component_status and decoded == old_slots["actors"][actor]["rows"]
        boundary = None
        if result.component_status:
            boundary = dict(memory_status=result.memory_status,
                            missing=hex(result.missing) if result.width else None,
                            width=result.width, next_slot=result.completed,
                            last_read_VA=hex(result.last_address), last_value=hex(result.last_value),
                            kind="unpublished-or-invalid-table-word" if not result.memory_status else "unreadable")
        negative = None
        if phase == "caller" and actor == "target":
            omitted = expected["locate"](result.table + 8, 8)
            failed, prefix, _, faults = execute(fn, reader, options, withheld=omitted)
            assert (failed.component_status, failed.memory_status, failed.completed,
                    failed.missing, failed.width) == (-2, 1, 1, omitted, 8)
            assert prefix == decoded[:1] and len(faults) == 1
            negative = dict(status="PASS_EXACT_PHYSICAL_HOLE", explicit_negative=True,
                            omitted_slot=1, completed=1, physical=hex(omitted), width=8)
        return dict(status="PASS_COMPLETE" if not result.component_status else "PASS_EXACT_BOUNDARY",
                    stage=result.stage, regions=result.regions, declared_slots=result.count,
                    completed_slots=result.completed, preallocated_slot_indices=list(range(result.completed)),
                    table=hex(result.table), physical_reads=len(accesses), translated_reads=result.reads,
                    translated_bytes=result.bytes, caller_saved_stores_installed=retired,
                    decoded=decoded, boundary=boundary, physical_failures=failures,
                    independent_physical_reads_equal=True,
                    old_slot_result_equal=True if phase == "caller" else None), negative


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    previous = source.load(source.handoff.LIVE / "monitor-slots/checks.json")
    topology = source.load(source.handoff.LIVE / "monitor-topology/checks.json")
    assert previous["status"] == "PASS_MONITOR_SLOTS" and topology["status"] == "PASS_MONITOR_TOPOLOGY"
    phases, negative = {}, None
    with tempfile.TemporaryDirectory(prefix="monitor-physical-slots-") as temporary:
        library = Path(temporary) / "slots.so"
        build = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                "-shared", "-fPIC", *[str(HERE / (unit + ".c")) for unit in
                                ("monitor_physical_slots", "monitor_regions", "monitor_slots")],
                                "-o", str(library)], capture_output=True, text=True)
        assert build.returncode == 0, "new physical slots composition compilation failed"
        lib = C.CDLL(str(library))
        fn = lib.vm_monitor_physical_slots
        fn.argtypes = [source.MonitorRead, C.c_void_p, U, U, U, C.POINTER(Slot),
                       C.c_size_t, C.POINTER(Result)]
        for phase in ("caller", "constructor", "exit"):
            cases = {}
            for actor in ("target", "C"):
                cases[actor], probe = compare(fn, phase, actor, previous)
                negative = probe or negative
            assert cases["target"] == cases["C"], (phase, "saved actor results differ")
            phases[phase] = cases["C"]
    report = dict(status="PASS_MONITOR_PHYSICAL_SLOTS", phases=phases, negative=negative,
                  physical_source="monitor_start_check.install() actor-specific saved overlays and saved retired caller stores",
                  publication="SPTM Args+150 pointer and +158 count; decoded by C through physical region records",
                  boot_CPU_evidence=dict(cpu_id=topology["registered_boot_cpu"],
                      source="monitor-topology/checks.json registered_boot_cpu; original j717ap CPU registration",
                      applies_to="caller topology branch; other phases receive no CPU identity inferred from slot count"),
                  interpretation="The decoded inventory describes preallocated records. Its count does not count running CPUs or identify TXM records. Unreadable or zero table words stop the composition.",
                  historical_checks_executed=0, original_instructions_executed=0,
                  bytes_filled=0,
                  dependencies=dict(execution=["Python3 standard library", "gcc"],
                      retained_reader_imports={name: metadata.version(name) for name in
                                               ("construct", "unicorn", "capstone")}),
                  source_rows="Each actor's physically read count/rows anchors from saved translated accesses")
    (OUT / "checks.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], {name: (row["declared_slots"], row["completed_slots"], row["boundary"])
                             for name, row in phases.items()})


if __name__ == "__main__":
    main()
