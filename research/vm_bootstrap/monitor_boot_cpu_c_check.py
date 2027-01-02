"""Compare the new C reader with retained boot-CPU associations only.

bind()/consume() also accept MonitorRead(('vm_monitor_published_read', lib))
and a newly generated publication pointer. No producer or old check is run.
"""
from contextlib import closing
import ctypes as C
from importlib import metadata
import json
from pathlib import Path
import subprocess
import tempfile

from monitor_boot_cpu import source
from monitor_physical_slots_check import Slot, Result as Slots

HERE = Path(__file__).resolve().parent
OUT = source.handoff.LIVE / "monitor-boot-cpu-c"
U = C.c_uint64
P = C.c_void_p
UNITS = ("monitor_boot_cpu", "secure_dt", "monitor_physical_slots", "monitor_slots", "monitor_regions")


class Options(C.Structure):
    _fields_ = [(name, U) for name in ("count_pa", "rows_pa", "args", "current_record", "tree_bytes")]


class Result(C.Structure):
    _fields_ = [("slots", Slots)] + [(name, U) for name in (
        "record", "slot", "slot_matches", "affinity", "ordinal", "tree", "tree_bytes",
        "cpus", "node", "cpu_id", "cpu_nodes", "node_matches", "name_bytes", "state_bytes",
        "reads", "bytes", "dt_reads", "dt_stop", "missing", "width")] + [
        (name, C.c_uint) for name in ("status", "memory_status", "dt_status", "fields")] + [
        ("name", C.c_char * 64), ("state", C.c_char * 32)]


def bind(lib):
    fn = lib.vm_monitor_boot_cpu
    fn.argtypes = [source.MonitorRead, P, C.POINTER(Options), C.POINTER(Slot),
                   C.c_size_t, C.POINTER(Result)]
    fn.restype = C.c_int
    return fn


def consume(lib, physical, context, options, capacity=32):
    """Physical reader and opaque context may be the live published C view."""
    rows = (Slot * capacity)()
    result = Result()
    rc = bind(lib)(physical, context, C.byref(options), rows, capacity, C.byref(result))
    assert rc == result.status
    return result, rows


def inspect(lib, phase, actor, expected, negatives=False):
    reader, previous, _ = source.install(phase, actor)
    with closing(reader):
        failed, reads = [], []
        withheld = None

        @source.MonitorRead
        def physical(_, address, output, width):
            if withheld is not None and address < withheld + 8 and withheld < address + width:
                failed.append((address, width))
                return 0
            try:
                raw = reader.read(address, width)
                if len(raw) != width:
                    raise KeyError("short physical read")
                C.memmove(output, raw, width)
                reads.append((address, width))
                return 1
            except Exception:
                failed.append((address, width))
                return 0

        options = Options(previous.count_pa, previous.rows_pa, previous.args,
                          int(expected["record"], 16), expected["known_tree_bytes"])
        got, _ = consume(lib, physical, None, options)
        assert not got.status and not failed, (phase, actor, got.status, got.dt_status,
                                               hex(got.dt_stop), hex(got.missing), got.width)
        assert got.slot_matches == got.node_matches == 1
        assert (got.slot, got.affinity, got.ordinal, got.cpu_id, got.name.decode(), got.state.decode()) == (
            expected["slot"], expected["registered_affinity"], expected["registration_ordinal"],
            expected["cpu_id"], expected["cpu_node"].rsplit("/", 1)[1], expected["declared_state"])
        assert got.slots.count == got.slots.completed == expected["preallocated_slots"]
        assert got.cpu_nodes == expected["cpu_nodes"] and got.fields == 7
        summary = dict(status="PASS_ASSOCIATED", slot=got.slot, cpu_id=got.cpu_id,
                       affinity=got.affinity, ordinal=got.ordinal, name=got.name.decode(),
                       declared_state=got.state.decode(), preallocated_slots=got.slots.count,
                       cpu_nodes=got.cpu_nodes, tree_bytes=got.tree_bytes,
                       physical_reads=len(reads), diagnostic_DT_reads=got.dt_reads,
                       slot_translated_reads=got.slots.reads, association_translated_reads=got.reads,
                       previous_python_result_equal=True)
        checks = {}
        if negatives:
            options.current_record = 0
            unknown, _ = consume(lib, physical, None, options)
            assert unknown.status == 1 and not unknown.slot_matches and not unknown.node_matches
            assert unknown.cpu_id == (1 << 64) - 1
            checks["unmatched_current_record"] = dict(status=unknown.status, matched=False)
            options.current_record = int(expected["record"], 16)
            withheld = int(expected["registration_stores"][0]["physical"], 16)
            failed.clear()
            hole, _ = consume(lib, physical, None, options)
            assert (hole.status, hole.memory_status, hole.missing, hole.width) == (6, 1, withheld, 8)
            assert failed == [(withheld, 8)]
            checks["missing_identity_word"] = dict(status=hole.status,
                physical=hex(hole.missing), width=hole.width, explicit_negative=True)
        return summary, checks


def main():
    previous = source.load(source.handoff.LIVE / "monitor-boot-cpu/checks.json")
    assert previous["status"] == "PASS_MONITOR_BOOT_CPU_ASSOCIATION"
    phases, negatives = {}, {}
    with tempfile.TemporaryDirectory(prefix="monitor-boot-cpu-c-") as temporary:
        library = Path(temporary) / "cpu.so"
        build = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-shared", "-fPIC", *[str(HERE / (unit + ".c")) for unit in UNITS],
            "-o", str(library)], capture_output=True, text=True)
        assert build.returncode == 0, build.stderr
        lib = C.CDLL(str(library))
        for phase in ("constructor", "exit"):
            actors = {}
            for actor in ("target", "C"):
                actors[actor], probe = inspect(lib, phase, actor, previous["phases"][phase][actor],
                                               negatives=phase == "constructor" and actor == "target")
                negatives.update(probe)
            assert actors["target"] == actors["C"]
            phases[phase] = actors["C"]
    result = dict(status="PASS_MONITOR_BOOT_CPU_C", phases=phases, negatives=negatives,
                  historical_checks_executed=0, producer_instructions_executed=0,
                  current_record="Explicit caller input from previously retained ordinary observations",
                  DT_scope="Existing secure_dt.c property/skip helpers, private diagnostic scratch and bounds; no remote writes",
                  physical_view="Same vm_monitor_read ABI as vm_monitor_published_read; checker uses retained physical snapshots",
                  compile_units=list(UNITS),
                  dependencies={name: metadata.version(name) for name in ("construct", "unicorn", "capstone")})
    OUT.mkdir(exist_ok=True, parents=True)
    (OUT / "checks.json").write_text(json.dumps(result, indent=2) + "\n")
    print(result["status"], {phase: (row["slot"], row["cpu_id"], row["declared_state"])
                             for phase, row in phases.items()})


if __name__ == "__main__":
    main()
