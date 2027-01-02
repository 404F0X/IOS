"""Compare the C template-copy projection with projected_file(), offline."""
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "txm_log"))
from model_check import projected_file
from monitor_tree_check import Result, Read, FIELDS
from monitor_ap_input_check import ROOT
from monitor_log_handoff_check import LIVE, catalog

OUT = LIVE / "monitor-tree-projection"


def serial(result):
    return dict({field: getattr(result, field) for field in FIELDS},
                root=result.root.decode(), model=result.model.decode())


def project(fn, raw, room=None):
    room = len(raw) if room is None else room
    source = (C.c_ubyte * len(raw)).from_buffer_copy(raw)
    output = (C.c_ubyte * (len(raw) + 32))(*([0xA5] * (len(raw) + 32)))
    result = Result()
    status = fn(source, len(raw), output, room, C.byref(result))
    assert bytes(source) == raw
    assert bytes(output)[len(raw):] == b"\xa5" * 32
    if status:
        assert bytes(output) == b"\xa5" * len(output)
    return status, bytes(output)[:len(raw)], serial(result)


def runtime(fn, raw):
    @Read
    def read(_, address, destination, width):
        available = raw[address:address + width]
        C.memmove(destination, available, len(available))
        return len(available)

    result = Result()
    status = fn(read, None, 0, len(raw), 0, C.byref(result))
    assert status == 0 and result.consumed == len(raw) and not result.template_markers
    return serial(result)


def main():
    case = catalog.load(ROOT / "exit/input.json.gz")
    raw = Path(case["plan"]["device_tree_input"]["source"]).read_bytes()
    expected, count = projected_file(case)
    assert len(raw) == len(expected) == 299284 and count == 86
    with tempfile.TemporaryDirectory(prefix="monitor-tree-projection-") as temporary:
        library = Path(temporary) / "tree.so"
        build = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                "-shared", "-fPIC", str(HERE / "monitor_tree.c"),
                                "-o", str(library)], capture_output=True, text=True)
        assert build.returncode == 0, build.stderr
        lib = C.CDLL(str(library))
        fn = lib.vm_monitor_tree_project
        fn.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.POINTER(Result)]
        fn.restype = C.c_int
        status, output, source_result = project(fn, raw)
        assert status == 0 and output == expected
        assert source_result["consumed"] == len(raw) and source_result["template_markers"] == count
        differences = [index for index, (before, after) in enumerate(zip(raw, output)) if before != after]
        offsets = [index - 3 for index in differences]
        assert len(offsets) == count and all(offset >= 0 for offset in offsets)
        for offset in offsets:
            before, = struct.unpack_from("<I", raw, offset)
            after, = struct.unpack_from("<I", output, offset)
            assert before & 0x80000000 and after == before & 0x7FFFFFFF
            assert offset % 4 == 0
        lib.vm_monitor_tree.argtypes = [Read, C.c_void_p, C.c_uint64, C.c_uint64,
                                        C.c_int, C.POINTER(Result)]
        parsed = runtime(lib.vm_monitor_tree, output)
        assert all(parsed[key] == source_result[key] for key in
                   ("consumed", "nodes", "properties", "root_children", "models", "root", "model"))
        negatives = {}
        for name, data, room in (("truncated", raw[:-1], None),
                                 ("trailing-bytes", raw + b"\0" * 4, None),
                                 ("second-root", raw + raw, None),
                                 ("short-output", raw, len(raw) - 1)):
            rc, _, detail = project(fn, data, room)
            assert rc != 0
            if name == "truncated":
                assert detail["failed_address"] == len(raw) - 1 and detail["failed_width"] > 0
            elif name in ("trailing-bytes", "second-root"):
                assert rc == 3 and detail["consumed"] == detail["failed_address"] == len(raw)
                assert detail["failed_width"] == len(data) - len(raw)
            else:
                assert rc == 2 and (detail["failed_address"], detail["failed_width"]) == (len(raw) - 1, 1)
            negatives[name] = dict(status=rc, consumed=detail["consumed"],
                                   failed_address=detail["failed_address"], failed_width=detail["failed_width"],
                                   source_unchanged=True, output_unchanged=True)
        for delta in (0, 1):
            backing = (C.c_ubyte * (len(raw) + 1)).from_buffer_copy(raw + b"\xa5")
            result = Result()
            rc = fn(backing, len(raw), C.byref(backing, delta), len(raw), C.byref(result))
            assert rc == 3 and bytes(backing) == raw + b"\xa5"
            negatives["overlap-" + str(delta)] = dict(status=rc, source_unchanged=True)
    report = dict(status="PASS_MONITOR_TREE_PROJECTION", bytes=len(raw), template_markers=count,
                  length_field_offsets=offsets, changed_bytes=len(differences),
                  independent_python="research/txm_log/model_check.py::projected_file",
                  independent_output_equal=True, source_unchanged=True, output_guard_unchanged=True,
                  source_result=source_result, runtime_result=parsed, negatives=negatives,
                  added_bytes=0, historical_checks_executed=0,
                  dependencies=["gcc", "existing research Python environment for the retained reader imports"])
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "checks.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], len(raw), count, source_result["nodes"], source_result["properties"])


if __name__ == "__main__":
    main()
