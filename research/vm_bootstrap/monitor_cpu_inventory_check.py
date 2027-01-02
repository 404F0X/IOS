"""Inventory saved ordinary /cpus declarations without running producers.

bind()/consume() accept the live vm_monitor_published_read callback/context.
The command compares constructor and handoff (saved exit) in both actors.
"""
from contextlib import closing
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from monitor_boot_cpu import PhysicalView, source
from sptm_io_defaults_input import _tree

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[3] / "sptm-boot-region-transition-live/monitor-cpu-inventory/compact.json"
U = C.c_uint64
MonitorRead = source.MonitorRead
UNITS = ("monitor_cpu_inventory", "monitor_regions", "secure_dt")


class Row(C.Structure):
    _fields_ = [(name, U) for name in (
        "node", "cpu_id", "cluster_id", "reg", "name_bytes", "cluster_type_bytes",
        "device_type_bytes", "state_bytes")] + [
        ("fields", C.c_uint), ("online_state", C.c_uint)] + [
        (name, C.c_char * 64) for name in ("name", "cluster_type", "device_type", "state")]


class Result(C.Structure):
    _fields_ = [(name, U) for name in (
        "tree", "tree_bytes", "cpus", "cpus_end", "cpus_matches", "declared_children", "completed",
        "reads", "bytes", "dt_reads", "dt_stop", "missing", "width")] + [
        (name, C.c_uint) for name in ("status", "memory_status", "dt_status")]


def bind(lib):
    fn = lib.vm_monitor_cpu_inventory
    fn.argtypes = [MonitorRead, C.c_void_p, U, U, U, U, C.POINTER(Row),
                   C.c_size_t, C.POINTER(Result)]
    fn.restype = C.c_int
    return fn


def consume(lib, physical, context, count_pa, rows_pa, tree_va, tree_bytes, capacity=64):
    """Return result and caller-owned rows; nonzero status preserves partials."""
    rows, result = (Row * capacity)(), Result()
    rc = bind(lib)(physical, context, count_pa, rows_pa, tree_va, tree_bytes,
                   rows, capacity, C.byref(result))
    assert rc == result.status
    return result, rows


def text(row, name):
    length = getattr(row, name + "_bytes")
    return C.string_at(C.addressof(row) + getattr(Row, name).offset, min(length, 63))


def decoded(row):
    def string(name, bit):
        return text(row, name).removesuffix(b"\0").decode("ascii") if row.fields & bit else None
    assert row.online_state == 0
    assert not row.fields & (64 | 128 | 256 | 512), "saved topology text truncated"
    return dict(name=string("name", 1),
                cpu_id=row.cpu_id if row.fields & 2 else None,
                reg=row.reg if row.fields & 1024 else None,
                cluster_id=row.cluster_id if row.fields & 4 else None,
                cluster_type=string("cluster_type", 8),
                device_type=string("device_type", 16),
                declared_state=string("state", 32),
                state_property_bytes=row.state_bytes if row.fields & 32 else None,
                online_state="unknown")


def inspect(lib, phase, actor, known):
    reader, options, _ = source.install(phase, actor)
    with closing(reader):
        view = PhysicalView(reader, options)
        tree, = struct.unpack("<Q", view.read(options.args + 8, 8))
        # Existing independent serialized-tree parser; no decoded node is
        # supplied to the C receiver and no earlier check is executed.
        end, nodes, spans, _ = _tree(lambda offset, width: view.read(tree + offset, width), known)
        assert end == known
        selected = [props for path, props in nodes.items()
                    if path.startswith("/device-tree/cpus/") and path.count("/") == 3]
        accesses, failures = [], []

        @MonitorRead
        def physical(_, address, output, width):
            try:
                raw = reader.read(address, width)
                if len(raw) != width:
                    raise ValueError("short physical read")
                C.memmove(output, raw, width)
                accesses.append(width)
                return 1
            except Exception as error:
                failures.append(type(error).__name__)
                return 0

        result, rows = consume(lib, physical, None, options.count_pa, options.rows_pa, tree, known)
        assert result.status == result.memory_status == 0 and not failures, (
            phase, actor, result.status, result.dt_status, result.width, failures)
        assert result.cpus_matches == 1 and result.declared_children == result.completed == len(selected)
        lo, hi = spans["/device-tree/cpus"]
        assert (result.cpus - tree, result.cpus_end - tree) == (lo, hi)
        case = source.load(source.handoff.ROOT / "input.json.gz")
        raw = Path(case["plan"]["device_tree_input"]["source"]).read_bytes()
        _, _, template_spans, changes = _tree(lambda pos, n: raw[pos:pos+n], len(raw), template=True)
        start, stop = template_spans["/device-tree/cpus"]
        template = bytearray(raw[start:stop])
        markers = [m for m in changes if start <= m["offset"] < stop]
        for m in markers:
            struct.pack_into("<I", template, m["offset"]-start, m["after"])
        runtime = view.read(tree + lo, hi - lo)
        assert runtime == template, ("CPU subtree mismatch", phase, actor, len(runtime), len(template))
        inventory = []
        for row, props in zip(rows[:result.completed], selected, strict=True):
            for key, name, bit in (("name", "name", 1), ("cluster-type", "cluster_type", 8),
                                   ("device_type", "device_type", 16), ("state", "state", 32)):
                assert bool(row.fields & bit) == (key in props)
                if key in props:
                    assert text(row, name) == props[key]
            for key, name, bit in (("cpu-id", "cpu_id", 2), ("cluster-id", "cluster_id", 4),
                                   ("reg", "reg", 1024)):
                assert bool(row.fields & bit) == (key in props)
                if key in props:
                    assert getattr(row, name) == int.from_bytes(props[key], "little")
            inventory.append(decoded(row))
        assert result.reads + len(view.rows) + 1 == len(accesses)
        summary = dict(declared_children=result.declared_children,
                       cpu_subtree_bytes=len(runtime), template_markers=len(markers),
                       projected_template_equal=True, raw_template_equal=runtime == raw[start:stop],
                       completed=result.completed, tree_bytes=known,
                       physical_reads=len(accesses), physical_bytes=sum(accesses),
                       translated_reads=result.reads, helper_reads=result.dt_reads,
                       independent_parser_equal=True, rows=inventory,
                       observed_online_count=None)
        if phase == "constructor" and actor == "target":
            partial, kept = consume(lib, physical, None, options.count_pa, options.rows_pa, tree, known, 1)
            assert partial.status == 7 and partial.declared_children == result.declared_children
            assert partial.completed == 1 and decoded(kept[0]) == inventory[0]
            summary["capacity_preserves_prefix"] = True
        return summary


def main():
    known = source.load(source.handoff.LIVE / "monitor-input/checks.json")["phases"]
    phases = {}
    with tempfile.TemporaryDirectory(prefix="monitor-cpu-inventory-") as tmp:
        library = Path(tmp) / "inventory.so"
        subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-shared", "-fPIC", *[str(HERE / (unit + ".c")) for unit in UNITS],
                        "-o", str(library)], check=True, capture_output=True, text=True)
        lib = C.CDLL(str(library))
        for label, phase in (("constructor", "constructor"), ("handoff", "exit")):
            actors = {actor: inspect(lib, phase, actor, known[phase]["known_tree_bytes"])
                      for actor in ("target", "C")}
            extra = actors["target"].pop("capacity_preserves_prefix", None)
            assert actors["target"] == actors["C"]
            phases[label] = actors["C"]
            if extra:
                phases[label]["capacity_preserves_prefix"] = True
    report = dict(passed=True, phases=phases, actors_compared=2, saved_snapshots=4,
                  constructor_handoff_rows_equal=phases["constructor"]["rows"] == phases["handoff"]["rows"],
                  producer_instructions_executed=0, receiver_physical_writes=0,
                  state_interpretation="Original ADT declaration text; observed online state remains unknown.")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(passed=True, phases={key: dict(declared_children=value["declared_children"],
          states=[row["declared_state"] for row in value["rows"]],
          cpu_ids=[row["cpu_id"] for row in value["rows"]]) for key, value in phases.items()})))


if __name__ == "__main__":
    main()
