"""Consume saved actual m1n1 r3 writes and reproduce their SPTM copy boundary.

Only this new data decoder/copy model is executed. Original producer, guest
and prior C flows are read from retained results, never rerun. No unretired
destination byte or unproduced post-structure pointer is filled.
"""
import ast
import ctypes as C
import gzip
from importlib import metadata
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
Q = HERE.parents[3]
ARTIFACTS = HERE.parent.parent.parent / "recovered-artifacts"
ROOT = Q / "sptm-loader-handoff-publication/revision3"
OUT = Q / "sptm-boot-region-transition-live/monitor-carrier-layout"
PIN = "1c6e5d8914628250709350418546f6bdc426f8cd"
M1N1 = ARTIFACTS / ("sources/m1n1-" + PIN + "/proxyclient/m1n1")
XNU = ARTIFACTS / "sources/xnu-xnu-10063.141.1/pexpert/pexpert/arm64/boot.h"
U = C.c_uint64
FIELDS = ("required_size consumed revision version first_word command_offset command_capacity command_length "
          "boot_flags_offset mem_actual_offset boot_flags mem_actual virt_base phys_base mem_size top "
          "devtree devtree_size machine_type").split()


class Layout(C.Structure):
    _fields_ = [(name, U) for name in FIELDS] + [("video", U * 6)] + [
        (name, U) for name in ("missing_offset", "missing_width", "available")]


class CopyResult(C.Structure):
    _fields_ = [(name, U) for name in "stop missing width reads writes store_bytes".split()]


Read = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.POINTER(U))
Write = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, U)


def load(path):
    with (gzip.open(path, "rt") if path.suffix == ".gz" else path.open()) as stream:
        return json.load(stream)


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def schemas():
    """Extract only literal wire geometry from actual tgtypes.py AST."""
    parsed = ast.parse((M1N1 / "tgtypes.py").read_text())

    def fields(call, start=0, prefix=""):
        offset, result = start, {}
        assert isinstance(call, ast.Call) and call.func.id == "Struct"
        for item in call.args:
            if isinstance(item, ast.Call) and item.func.id == "Padding":
                offset += ast.literal_eval(item.args[0])
                continue
            assert isinstance(item, ast.BinOp) and isinstance(item.op, ast.Div)
            name, wire = prefix + ast.literal_eval(item.left), item.right
            assert isinstance(wire, ast.Call)
            kind = wire.func.id
            if kind == "Struct":
                offset, child = fields(wire, offset, name + ".")
                result.update(child)
                continue
            if kind == "PaddedString":
                width = ast.literal_eval(wire.args[0])
            else:
                assert kind == "Hex"
                integer = wire.args[0].id
                assert integer in ("Int16ul", "Int32ul", "Int64ul")
                width = {"Int16ul": 2, "Int32ul": 4, "Int64ul": 8}[integer]
            result[name] = (offset, width)
            offset += width
        return offset, result

    result = {}
    for revision in (1, 2, 3):
        name = "BootArgs_r" + str(revision)
        (node,) = [item for item in parsed.body if isinstance(item, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == name for target in item.targets)]
        size, ranges = fields(node.value)
        result[revision] = dict(bytes=size, fields=ranges, source_line=node.lineno)
    return result


def python_decode(raw, geometry):
    revision = int.from_bytes(raw[:2], "little")
    schema = geometry[max(1, revision)]
    assert len(raw) >= schema["bytes"]
    ranges = schema["fields"]

    def number(name):
        offset, width = ranges[name]
        return int.from_bytes(raw[offset:offset + width], "little")

    command, capacity = ranges["cmdline"]
    text = raw[command:command + capacity].split(b"\0", 1)[0]
    return dict(required_size=schema["bytes"], consumed=schema["bytes"], revision=revision,
                version=number("version"), first_word=int.from_bytes(raw[:8], "little"),
                command_offset=command, command_capacity=capacity, command_length=len(text),
                boot_flags_offset=ranges["boot_flags"][0], mem_actual_offset=ranges["mem_size_actual"][0],
                boot_flags=number("boot_flags"), mem_actual=number("mem_size_actual"),
                virt_base=number("virt_base"), phys_base=number("phys_base"), mem_size=number("mem_size"),
                top=number("top_of_kernel_data"), devtree=number("devtree"), devtree_size=number("devtree_size"),
                machine_type=number("machine_type"), video=[number("video." + field) for field in
                ("base", "display", "stride", "width", "height", "depth")],
                missing_offset=0, missing_width=0, available=0)


def decode(fn, raw):
    buffer = (C.c_uint8 * len(raw)).from_buffer_copy(raw)
    out = Layout()
    code = fn(buffer, len(raw), C.byref(out))
    result = {name: getattr(out, name) for name, _ in Layout._fields_ if name != "video"}
    result["video"] = list(out.video)
    return code, result


def published(producer):
    """Require a completely written1152B registry, not reservation contents."""
    base = producer["BootArgs_address"]
    records = producer["late"]["BootArgs_published"]
    cells = {}
    for event in records:
        raw = bytes.fromhex(event["data"])
        assert len(raw) == event["length"]
        cells.update(enumerate(raw, event["address"] - base))
    assert len(cells) == producer["BootArgs_retired_length"] == 1152
    assert sorted(cells) == list(range(1152))
    return bytes(cells[index] for index in range(1152)), records


def spans(cells):
    result = []
    for offset in sorted(cells):
        if result and offset == result[-1][0] + len(result[-1][1]):
            result[-1][1].append(cells[offset])
        else:
            result.append((offset, bytearray([cells[offset]])))
    return [(offset, bytes(raw)) for offset, raw in result]


def copy_prefix(fn, raw, source, destination, base):
    accesses, attempts, cells, errors = [], [], {}, []

    @Read
    def read(_, pc, address, output):
        offset = address - source
        if offset < 0 or offset + 8 > len(raw):
            attempts.append(dict(pc=hex(pc), address=hex(address), width=8))
            return 0
        data = raw[offset:offset + 8]
        output[0] = int.from_bytes(data, "little")
        accesses.append(["r", pc, address, 8, data.hex()])
        return 1

    @Write
    def write(_, pc, address, value):
        if not destination <= address <= destination + 0x488 - 8:
            errors.append((address, pc))
            return 0
        data = value.to_bytes(8, "little")
        cells.update(enumerate(data, address - destination))
        accesses.append(["w", pc, address, 8, data.hex()])
        return 1

    out = CopyResult()
    code = fn(read, write, None, base, source, destination, 0x488, C.byref(out))
    assert not errors, errors
    assert code == 1 and len(attempts) == 1
    return out, accesses, spans(cells), attempts


def load_r3(actor):
    """Return exactly1152 bytes from the saved actual source publication.

    This is a source-component sample, not a completed SPTM/native handoff.
    It contains no post-structure debug pointer and no software trailer.
    """
    if actor not in ("target", "C"):
        raise ValueError("actor must be 'target' or 'C'")
    report = load(OUT / "checks.json")
    assert report["status"] == "PASS_MONITOR_CARRIER_LAYOUT"
    raw = (OUT / report["actors"][actor]["published_sample"]).read_bytes()
    assert len(raw) == 1152
    return raw


def copied_spans(actor):
    """Return only actual retired destination ranges as(offset, bytes)."""
    if actor not in ("target", "C"):
        raise ValueError("actor must be 'target' or 'C'")
    report = load(OUT / "checks.json")
    return [(row["offset"], bytes.fromhex(row["data"])) for row in report["actors"][actor]["copied_spans"]]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    geometry = schemas()
    original = load(ROOT / "target.json.gz")
    own = load(ROOT / "C-r3-v1/C.json.gz")
    while "producer" not in own:
        own = own["continuation"]
    case = load(ROOT / "input.json.gz")
    base = (case["image_load_base"] - 0x4000 + case["fields"]["virt_base"] - case["fields"]["phys_base"]) & ((1 << 64) - 1)
    save(OUT / "experiment.json", dict(
        hypothesis="Both retained actual r3 publications decode as the complete1152B wire; "
                   "a new data-only C copy path reproduces exactly the saved SPTM retired prefix and missing+480 read.",
        source_domain="Explicit m1n1 caller objects and source publication; native revision/admission remains unknown.",
        previous_guest_or_source_flows_reexecuted=0,
        destination_bytes_authority="Retired stores only; neither reservation nor initial backing grants written bytes."))
    with tempfile.TemporaryDirectory(prefix="monitor-carrier-layout-") as temporary:
        temporary = Path(temporary)
        include = temporary / "include/pexpert/arm"
        include.mkdir(parents=True)
        # Real boot.h defines boot_args itself. These include-only dependencies
        # contribute no member declarations; their unused helpers/macros are
        # outside this LP64 sizeof/offsetof compilation.
        for name in ("consistent_debug.h", "protos.h"):
            (include / name).write_text("/* unused transitive dependency for layout extraction */\n")
        library = temporary / "layout.so"
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                   "-I" + str(temporary / "include"), '-DVM_MONITOR_XNU_BOOT_HEADER="' + str(XNU) + '"',
                   str(HERE / "monitor_carrier_layout.c"), "-o", str(library)]
        build = subprocess.run(command, text=True, capture_output=True)
        (OUT / "build.log").write_text(" ".join(command) + "\n" + build.stdout + build.stderr)
        assert build.returncode == 0, build.stderr
        lib = C.CDLL(str(library))
        parser = lib.vm_monitor_carrier_layout
        parser.argtypes = [C.POINTER(C.c_uint8), C.c_size_t, C.POINTER(Layout)]
        copier = lib.vm_monitor_carrier_copy
        copier.argtypes = [Read, Write, C.c_void_p, U, U, U, U, C.POINTER(CopyResult)]
        xnu = (U * 13)()
        lib.vm_monitor_carrier_xnu_layout.argtypes = [C.POINTER(U)]
        lib.vm_monitor_carrier_xnu_layout(xnu)
        names = ("bytes", "command_offset", "command_capacity", "boot_flags_offset", "mem_actual_offset",
                 "virt_base_offset", "devtree_offset", "kBootArgsRevision", "kBootArgsRevision2",
                 "kBootArgsVersion1", "kBootArgsVersion2", "sizeof_unsigned_long", "sizeof_pointer")
        actual_xnu = dict(zip(names, xnu, strict=True))
        assert (actual_xnu["sizeof_unsigned_long"], actual_xnu["sizeof_pointer"]) == (8, 8)
        assert (actual_xnu["bytes"], actual_xnu["command_offset"], actual_xnu["command_capacity"],
                actual_xnu["boot_flags_offset"], actual_xnu["mem_actual_offset"]) == (1152, 108, 1024, 0x470, 0x478)
        reports = {}
        copy_sites = {0x6BBC4, 0x6BBD0, 0x6BBDC, 0x6BBE8, 0x6BBF0, 0x6BC04, 0x6BC08, 0x6BC10}
        for actor, saved in (("target", original), ("C", own)):
            raw, records = published(saved["producer"])
            code, decoded = decode(parser, raw)
            assert code == 0 and decoded == python_decode(raw, geometry)
            assert (decoded["revision"], decoded["version"]) == (3, 0)
            expected_accesses = [row for row in saved["accesses"] if row[1] - base in copy_sites]
            source = expected_accesses[0][2]
            destination = base + 0x58258
            result, accesses, retired, attempts = copy_prefix(copier, raw, source, destination, base)
            assert accesses == expected_accesses
            assert result.stop == base + 0x6BC04 and result.missing == source + 0x480 and result.width == 8
            assert saved["strict"][0][2:4] == [saved["producer"]["BootArgs_address"] + 0x480, 8]
            assert result.store_bytes == 1120
            assert len(retired) == 1 and retired[0][0] == 0 and len(retired[0][1]) == 1096
            assert retired[0][1] == raw[:1096]
            if actor == "target":
                assert saved["stop"] == result.stop
            else:
                assert saved["result"]["stop"] == result.stop
            file = actor + "-r3-published.bin"
            (OUT / file).write_bytes(raw)
            (OUT / (actor + "-copy-retired-0000-0448.bin")).write_bytes(retired[0][1])
            save(OUT / (actor + "-copy-accesses.json"), dict(accesses=accesses, failed_read=attempts[0]))
            reports[actor] = dict(
                saved_result=str(ROOT / ("target.json.gz" if actor == "target" else "C-r3-v1/C.json.gz")),
                published_sample=file, published_address=hex(saved["producer"]["BootArgs_address"]),
                published_bytes=len(raw), publication_records=len(records), decoded=decoded,
                copy_source=hex(source), copy_destination=hex(destination), copy_requested=0x488,
                retired_store_bytes=result.store_bytes, unique_retired_bytes=1096,
                source_bytes_with_successful_read_beats=len({a - source + j for mode, pc, a, n, data
                                                           in accesses if mode == "r" for j in range(n)}),
                copied_spans=[dict(offset=offset, bytes=len(data), data=data.hex()) for offset, data in retired],
                missing_source_range=[0x480, 0x488], unwritten_r3_destination_range=[0x448, 0x480],
                unretired_requested_destination_range=[0x448, 0x488],
                failed_read=attempts[0], copied_mem_size_actual_available=False,
                source_mem_size_actual_available=True, original_copy_journal_equal=True)
        assert reports["target"]["copied_spans"] == reports["C"]["copied_spans"]
        assert (OUT / reports["target"]["published_sample"]).read_bytes() == (OUT / reports["C"]["published_sample"]).read_bytes()
        # The final field is checked precisely, without supplying its last byte.
        short_code, short = decode(parser, raw[:-1])
        assert short_code == 1 and (short["missing_offset"], short["missing_width"], short["available"]) == (0x478, 8, 7)
        probe_path = Q / "sptm-bootargs-source/revision-3-complete-caller-comparison.json"
        probe = load(probe_path)
        (probe_write,) = probe["original"]["writes"]
        probe_code, probe_decoded = decode(parser, bytes.fromhex(probe_write["data"]))
        assert probe_code == 0 and (probe_decoded["revision"], probe_decoded["version"]) == (3, 0x1234)
    cold = load(ROOT / "cold-entry/C-cold-v1/checks.json")
    dependencies = {}
    for package in ("construct", "unicorn", "capstone"):
        try:
            dependencies[package] = metadata.version(package)
        except metadata.PackageNotFoundError:
            dependencies[package] = "retained-flow dependency; not required by this standalone checker"
    report = dict(
        status="PASS_MONITOR_CARRIER_LAYOUT", actors=reports,
        m1n1=dict(commit=PIN, schema=str(M1N1 / "tgtypes.py"), writer=str(M1N1 / "hv/__init__.py"),
                  writer_lines=[1823, 1837], schema_geometry=geometry),
        XNU=dict(source=str(XNU), compiled_actual_header_layout=actual_xnu,
                 compilation_boundary="LP64 host ABI; two unused transitive headers replaced by empty temporary includes. "
                                      "The actual unmodified boot_args declaration and constants are compiled."),
        version_probe=dict(saved_source=str(probe_path), revision=probe_decoded["revision"],
                           version=probe_decoded["version"], geometry_unchanged=True),
        source_boundary="Actual writer produces all1152 r3 bytes, ending at+480; no trailing debug pointer is published.",
        copy_boundary="SPTM requests1160 bytes; saved retired destination prefix ends at+448. "
                      "Its missing+480 read prevents the remaining56 r3 bytes and extra8 bytes from being stored.",
        cold_boundary=dict(source=str(ROOT / "cold-entry/C-cold-v1/checks.json"),
                           saved_status=cold["status"], missing=cold["strict"], replayed=False),
        layout_difference="m1n1 r2 uses608 command bytes, flags+2D0, actual RAM+2D8, size736; "
                          "r3 uses1024, +470/+478, size1152, matching the retained XNU struct geometry. "
                          "XNU header names revisions1/2 and versions1/2; neither source sample version0 nor "
                          "the distinct revision3 selector establishes native admission.",
        dependencies=dict(new_checker=["Python3 standard library", "gcc"], retained_flows=dependencies,
                          m1n1_package="AsahiLinux/m1n1@" + PIN),
        new_original_guest_or_source_execution=0, unknown_bytes_added=0,
        short_last_field=dict(status=short_code, missing_offset=short["missing_offset"],
                              missing_width=short["missing_width"], available=short["available"]))
    save(OUT / "checks.json", report)
    print(report["status"], "source", len(load_r3("C")), "retired_destination", sum(len(b) for _, b in copied_spans("C")),
          "XNU", actual_xnu, "dependencies", dependencies)


if __name__ == "__main__":
    main()
