"""Read-only structural diagnostics of each saved SPTM actor's analysis ADT.

Reuses the existing serialized-ADT walker as the independent Python parser.
Only this new C reader is compiled/executed; no previous flow is replayed.
tree_input(ram) returns exactly one complete, continuously readable root.
"""
from contextlib import closing
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from sptm_io_defaults_input import _tree

HERE = Path(__file__).resolve().parent
FIELDS = ("consumed nodes properties root_children models template_markers "
          "failed_address failed_width byte_hash").split()
Read = C.CFUNCTYPE(C.c_size_t, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)


class Result(C.Structure):
    _fields_ = [(key, C.c_uint64) for key in FIELDS] + [
        ("root", C.c_char * 64), ("model", C.c_char * 128)]


def tree_input(ram):
    """Return only the serialized root, including its real alignment bytes.

    ``ram`` supplies tree, length and read(VA, width). Missing records, values
    or padding raise their original read exception. No reservation padding,
    trailing bytes, firmware template or absent properties are synthesized.
    """
    end, _, _, _ = _tree(lambda offset, width: ram.read(ram.tree + offset, width), ram.length)
    raw = ram.read(ram.tree, end)
    if len(raw) != end:
        raise ValueError(("short complete ADT", ram.tree, end, len(raw)))
    return raw


def hash_bytes(raw):
    value = 14695981039346656037
    for byte in raw:
        value = ((value ^ byte) * 1099511628211) & ((1 << 64) - 1)
    return value


def python_tree(read, capacity, *, template=False):
    end, nodes, spans, changes = _tree(read, capacity, template=template)
    root_path = next(path for path in nodes if path.count("/") == 1)
    root = nodes[root_path]
    raw = read(0, end)
    # The existing walker indexes nodes by path, so repeated sibling names
    # overwrite map entries. Count wire records separately without collapsing
    # them; the firmware actually contains such a repeated path.
    node_count = property_count = 0

    def account(offset):
        nonlocal node_count, property_count
        properties, children = struct.unpack_from("<II", raw, offset)
        node_count += 1
        property_count += properties
        offset += 8
        for _ in range(properties):
            length = struct.unpack_from("<I", raw, offset + 32)[0] & 0x7FFFFFFF
            offset = (offset + 36 + length + 3) & ~3
        for _ in range(children):
            offset = account(offset)
        return offset

    assert account(0) == end
    return dict(consumed=end, nodes=node_count, properties=property_count,
                root_children=struct.unpack_from("<I", raw, 4)[0],
                models=sum("model" in props for props in nodes.values()),
                template_markers=len(changes), failed_address=0, failed_width=0,
                byte_hash=hash_bytes(raw), root=root["name"].split(b"\0")[0].decode(),
                model=root.get("model", b"").split(b"\0")[0].decode()), nodes, spans


def invoke(fn, read, base, capacity, *, template=False):
    accesses, errors = [], []

    @Read
    def callback(_, address, destination, width):
        try:
            try:
                raw = read(address, width)
            except (KeyError, RuntimeError):
                # Recover only the existing contiguous prefix of a failed
                # span. The C result then identifies its first missing byte.
                prefix = bytearray()
                for index in range(width):
                    try:
                        part = read(address + index, 1)
                    except (KeyError, RuntimeError):
                        break
                    if len(part) != 1:
                        break
                    prefix.extend(part)
                raw = bytes(prefix)
            assert len(raw) <= width
            if raw:
                C.memmove(destination, raw, len(raw))
            accesses.append((address, width, len(raw)))
            return len(raw)
        except Exception as error:
            errors.append(repr(error))
            return 0

    result = Result()
    status = fn(callback, None, base, capacity, template, C.byref(result))
    assert not errors, errors
    parsed = {key: getattr(result, key) for key in FIELDS}
    parsed.update(root=result.root.decode(), model=result.model.decode())
    return status, parsed, accesses


def main():
    import monitor_log_handoff_check as handoff
    catalog = handoff.catalog
    out = handoff.LIVE / "monitor-tree"
    out.mkdir(parents=True, exist_ok=True)
    case = catalog.load(handoff.ROOT / "input.json.gz")
    sources = {"target": handoff.ROOT / "phase/target.json.gz",
               "C": handoff.ROOT / "C-v1/C.json.gz"}
    template = HERE.parent.parent.parent / "recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload"
    manifest = catalog.load(template.parent / "restore-21G101.json")
    assert manifest["build"] == "21G101"
    file_raw = template.read_bytes()
    file_expected, file_nodes, file_spans = python_tree(
        lambda offset, width: file_raw[offset:offset + width], len(file_raw), template=True)
    reports, raw_pair, negatives = {}, [], []
    with tempfile.TemporaryDirectory(prefix="monitor-tree-") as temporary:
        library = Path(temporary) / "tree.so"
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                   str(HERE / "monitor_tree.c"), "-o", str(library)]
        build = subprocess.run(command, text=True, capture_output=True)
        (out / "build.log").write_text(" ".join(command) + "\n" + build.stdout + build.stderr)
        assert build.returncode == 0, build.stderr
        library = C.CDLL(str(library))
        fn = library.vm_monitor_tree
        fn.argtypes = [Read, C.c_void_p, C.c_uint64, C.c_uint64, C.c_int, C.POINTER(Result)]
        fn.restype = C.c_int
        status, file_result, _ = invoke(fn, lambda address, width: file_raw[address:address + width],
                                        0, len(file_raw), template=True)
        assert status == 0 and file_result == file_expected, (status, file_result, file_expected)
        assert file_result["consumed"] == len(file_raw)
        for actor, path in sources.items():
            saved = catalog.load(path)
            if actor == "C":
                saved = saved["stages"][-1]
            with closing(handoff.LoaderBacking(case["plan"])) as reader:
                ram = handoff.Phase(case, saved, reader)
                status, result, accesses = invoke(fn, ram.read, ram.tree, ram.length)
                assert status == 0, (actor, status, result)
                expected, nodes, spans = python_tree(
                    lambda offset, width: ram.read(ram.tree + offset, width), ram.length)
                assert result == expected
                raw = tree_input(ram)
                assert len(raw) == result["consumed"]
                raw_pair.append(raw)
                (out / (actor + "-tree.bin")).write_bytes(raw)
                assert max(address + width for address, width, _ in accesses) == ram.tree + len(raw)
                common = nodes.keys() & file_nodes.keys()
                common_properties = sum(len(nodes[path].keys() & file_nodes[path].keys()) for path in common)
                equal_values = sum(nodes[path][key] == file_nodes[path][key] for path in common
                                   for key in nodes[path].keys() & file_nodes[path].keys())
                reports[actor] = dict(
                    source=str(path), tree=hex(ram.tree), physical_tree=hex(ram.tree_pa),
                    declared_capacity=ram.length, known_overlay_bytes=ram.present,
                    actual_range=[hex(ram.tree), hex(ram.tree + len(raw))],
                    complete_serialized_root=True, known_bytes_after_root=ram.present - len(raw),
                    model_present=bool(result["model"]), parsed=result,
                    python_parser_equal=True, exported_input_bytes=len(raw),
                    firmware_comparison=dict(root_equal=result["root"] == file_result["root"],
                                             full_tree_equal=raw == file_raw,
                                             structure_equal=spans == file_spans,
                                             common_nodes=len(common), common_properties=common_properties,
                                             equal_common_property_values=equal_values,
                                             file_model=file_result["model"],
                                             analysis_model=result["model"]),
                    reads=len(accesses))
                if actor == "C":
                    # A known-prefix view tests exact short reads without
                    # modifying saved bytes or filling any unknown range.
                    for cut in (7, 43, len(raw) - 1):
                        def short(address, width, cut=cut):
                            count = max(0, min(width, ram.tree + cut - address))
                            return ram.read(address, count) if count else b""
                        code, partial, reads = invoke(fn, short, ram.tree, ram.length)
                        assert code == 1 and partial["failed_address"] == ram.tree + cut
                        assert partial["consumed"] == cut and reads[-1][2] < reads[-1][1]
                        negatives.append(dict(cut=cut, status=code, failed_address=hex(partial["failed_address"]),
                                              failed_width=partial["failed_width"]))
                    code, partial, _ = invoke(fn, ram.read, ram.tree, len(raw) - 1)
                    assert code == 2 and partial["failed_address"] == ram.tree + len(raw) - 1
                    negatives.append(dict(case="declared_extent_short", status=code,
                                          failed_address=hex(partial["failed_address"])))
    assert raw_pair[0] == raw_pair[1]
    assert reports["target"]["parsed"] == reports["C"]["parsed"]
    report = dict(status="PASS_MONITOR_TREE", actors=reports,
                  firmware=dict(source=str(template), restore_build=manifest["build"],
                                parsed=file_result, independent_parser_equal=True),
                  short_reads=negatives, original_execution_rerun=False,
                  parser_reused="sptm_io_defaults_input._tree",
                  interpretation="One complete analysis root fits within the known prefix. "
                                 "Bytes after that root are outside its serialized tree. "
                                 "The analysis root lacks model; firmware model is reported separately.")
    catalog.write(out / "checks.json", report)
    print(report["status"], json.dumps(reports["target"]["parsed"]),
          "known", reports["target"]["known_overlay_bytes"],
          "capacity", reports["target"]["declared_capacity"], "file", json.dumps(file_result))


if __name__ == "__main__":
    main()
