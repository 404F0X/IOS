"""Execute pinned m1n1 Register64 + original SEPMessage; no hardware imports.

This adapter is application code, not a replacement implementation of the codec.
The unmodified upstream utils module and SEPMessage AST are executed directly.
"""
from __future__ import annotations

import argparse
import ast
import gzip
import hashlib
import importlib.metadata
import json
from pathlib import Path
import sys
import types

PIN = "1c6e5d8914628250709350418546f6bdc426f8cd"
SOURCE_HASHES = {
    "proxyclient/m1n1/utils.py": "ad0a09d8c0e86dd930f7550d3ad5e930129296c98ffc2f58df2506a421154ad6",
    "proxyclient/m1n1/hw/sep.py": "cc16a717bf130b3a59a6ecdef9251c4ad26fbaa5727e03347c2e2426759d10ba",
}
K = 0xfffffe0000000000
PACKET_PC = K + 0x951a360


class CommunitySEPCodec:
    """Original class codec with strict unsigned-width checks at the API edge.

    source_root: extracted m1n1-PIN directory, not its proxyclient subdirectory.
    decode(u64) -> {field: int}; encode(exact_fields) -> u64.
    message_type is the actual upstream SEPMessage subclass of upstream Register64.
    layout is derived from that class, never a second copy of its bit positions.
    """

    def __init__(self, source_root):
        self.source_root = Path(source_root)
        sources = {}
        for relative, expected in SOURCE_HASHES.items():
            data = (self.source_root / relative).read_bytes()
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"pinned source mismatch: {relative}")
            sources[relative] = data
        utils_path = self.source_root / "proxyclient/m1n1/utils.py"
        # No package __init__, ASC, SEP object, or hardware transport is imported.
        # Register Reloadable's module metadata is retained as upstream expects.
        utils = types.ModuleType("_sep_community_original_utils_" + PIN)
        utils.__file__ = str(utils_path)
        sys.modules[utils.__name__] = utils
        exec(compile(sources["proxyclient/m1n1/utils.py"], str(utils_path), "exec"), utils.__dict__)
        sep_path = self.source_root / "proxyclient/m1n1/hw/sep.py"
        tree = ast.parse(sources["proxyclient/m1n1/hw/sep.py"], filename=str(sep_path))
        definitions = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "SEPMessage"]
        if len(definitions) != 1:
            raise ValueError("one original SEPMessage definition required")
        definition = definitions[0]
        namespace = {"__name__": "_sep_community_original_message", "Register64": utils.Register64}
        exec(compile(ast.Module(body=[definition], type_ignores=[]), str(sep_path), "exec"), namespace)
        self.message_type = namespace["SEPMessage"]
        self.layout = {}
        occupied = 0
        for name in self.message_type._fields_list:
            msb, lsb = getattr(self.message_type, name)
            mask = ((1 << (msb - lsb + 1)) - 1) << lsb
            if not 0 <= lsb <= msb < 64 or occupied & mask:
                raise ValueError("invalid or overlapping original fields")
            occupied |= mask
            self.layout[name] = {"msb": msb, "lsb": lsb, "maximum": (1 << (msb - lsb + 1)) - 1}
        if occupied != (1 << 64) - 1:
            raise ValueError("original fields must cover uint64")
        self.source = {
            "project": "AsahiLinux/m1n1", "commit": PIN,
            "upstream": f"https://github.com/AsahiLinux/m1n1/blob/{PIN}/proxyclient/m1n1/hw/sep.py",
            "sha256": SOURCE_HASHES,
            "SEPMessage_lines": [definition.lineno, definition.end_lineno],
            "execution_scope": "full original utils.py and untouched original SEPMessage ClassDef only",
            "construct_version": importlib.metadata.version("construct"),
        }

    @staticmethod
    def _unsigned(value, maximum, label):
        if type(value) is not int or not 0 <= value <= maximum:
            raise ValueError(f"{label} outside unsigned range 0..{maximum}")

    def decode(self, value):
        self._unsigned(value, (1 << 64) - 1, "message")
        return dict(self.message_type(value).fields)

    def encode(self, fields):
        if set(fields) != set(self.layout):
            raise ValueError("all original fields, and no extra fields, required")
        for name, descriptor in self.layout.items():
            self._unsigned(fields[name], descriptor["maximum"], name)
        return int(self.message_type(**fields))

    def roundtrip(self, value):
        fields = self.decode(value)
        if self.encode(fields) != value:
            raise AssertionError("original class roundtrip differs")
        return fields


def _read(saved, address, width):
    """Read only the required small range from saved sparse RAM blocks."""
    result = bytearray()
    for current in range(address, address + width):
        hits = []
        for block in saved["memory"]:
            start = int(block["address"], 16)
            offset = current - start
            if 0 <= offset < len(block["data_hex"]) // 2:
                hits.append(int(block["data_hex"][offset * 2:offset * 2 + 2], 16))
        if len(hits) != 1:
            raise ValueError(f"saved RAM missing/overlapping at {current:#x}")
        result.append(hits[0])
    return int.from_bytes(result, "little")


def _paths(root):
    root = Path(root)
    baseline = json.loads((root / "checks.json").read_text())
    if baseline["status"] != "PASS":
        raise ValueError("accepted target result required")
    for row in baseline["paths"]:
        name = row["name"]
        if Path(name).name != name or name in (".", ".."):
            raise ValueError("invalid case name")
        path = root / name / "checkpoint.json.gz"
        with gzip.open(path, "rt") as stream:
            saved = json.load(stream)
        yield row, saved, path


def check_saved_messages(codec, send_root, receive_root):
    """Inspect prior checkpoints/results only; never import or run target code."""
    sends, receives = [], []
    packet_count = roundtrips = 0
    for row, saved, path in _paths(send_root):
        frame = saved["initial_frame"]
        x = [int(v, 16) for v in frame["x"]]
        raw = _read(saved, x[2], 8)
        fields = codec.roundtrip(raw)
        roundtrips += 1
        item = {"name": row["name"], "checkpoint": str(path),
                "input_origin": "existing explicit LAB send fixture", "input": hex(raw), "fields": fields}
        writes = [t for t in saved["trace"] if t["op"] == "store" and t["pc"] == PACKET_PC]
        if writes:
            if len(writes) != 2 or any(t["width"] != 8 for t in writes):
                raise AssertionError("expected actual packet STP pair")
            packet, reserved = writes
            assert reserved["address"] == packet["address"] + 8 and reserved["value"] == 0
            actual = codec.roundtrip(packet["value"])
            roundtrips += 1
            expected = dict(fields)
            flags = _read(saved, x[4], 4)
            endpoint = _read(saved, x[1], 4)
            # Previously established target rule, compared using original class fields.
            if not flags & 2:
                expected["EP"] = endpoint & 255
            assert actual == expected
            assert int(row["request"], 16) == packet["value"]
            item.update(packet=hex(packet["value"]), packet_fields=actual,
                        producer_pc=hex(PACKET_PC), packet_address=hex(packet["address"]),
                        target_endpoint_rule_equal=True, reserved_word_zero=True)
            packet_count += 1
        else:
            assert row["request"] is None
            item["packet_produced"] = False
        sends.append(item)
    type_reads = debug_checks = queue_checks = endpoint_log_checks = 0
    for row, saved, path in _paths(receive_root):
        case, frame = saved["explicit_component_input"], saved["initial_frame"]
        raw = int(frame["x"][8], 16)
        sp = int(frame["sp"], 16)
        fields = codec.roundtrip(raw)
        roundtrips += 1
        assert _read(saved, sp + 0x28, 8) == raw
        assert fields["EP"] == case["endpoint"]
        if "opcode" in case:
            assert fields["TYPE"] == case["opcode"]
        evidence = ["saved message bytes", "explicit endpoint"]
        for access in saved["trace"]:
            if access["op"] == "load" and access.get("address") == sp + 0x2a and access["width"] == 1:
                assert access["value"] == fields["TYPE"]
                type_reads += 1
                evidence.append("target TYPE byte load")
            if case.get("queue") and access["op"] == "store" and access["width"] == 8:
                manager = int(frame["x"][19], 16)
                if access["address"] == manager + 0xa68 + case["index"] * 8:
                    assert access["value"] == raw
                    queue_checks += 1
                    evidence.append("target queue packet store")
        request = saved.get("required") or {}
        role = request.get("role")
        if role == "receive debug trace":
            low = dict(fields, DATA=0)
            assert request["args"][1] == codec.encode(low)
            assert request["args"][2] == fields["DATA"]
            debug_checks += 1
            evidence.append("target debug low word/DATA arguments")
        if role in ("bad endpoint log", "unregistered endpoint log"):
            assert request["stack_arguments"] == [fields["EP"]]
            endpoint_log_checks += 1
            evidence.append("target endpoint log argument")
        if role == "state4 receive handler":
            assert request["args"][1] == sp + 0x28
            evidence.append("target handler message pointer")
        receives.append({"name": row["name"], "checkpoint": str(path), "input": hex(raw),
                         "input_origin": "existing explicit LAB receive fixture",
                         "scope": "lookup-only fixture context" if case.get("lookup") else "post-pop dispatcher/queue input",
                         "fields": fields, "target_evidence": evidence, "saved_target_stop_role": role})
    return {"send_cases": sends, "receive_cases": receives,
            "summary": {"send_inputs": len(sends), "actual_packets_at_951a360": packet_count,
                        "send_paths_without_packet": len(sends) - packet_count,
                        "receive_inputs": len(receives), "original_class_roundtrips": roundtrips,
                        "target_TYPE_byte_loads": type_reads, "target_queue_packet_stores": queue_checks,
                        "target_debug_argument_checks": debug_checks, "target_endpoint_log_checks": endpoint_log_checks}}


def check_ranges(codec):
    """Synthetic boundary checks, separate from the pre-existing LAB messages."""
    passed = 0
    for value in (0, (1 << 64) - 1):
        codec.roundtrip(value)
        passed += 1
    zero = {name: 0 for name in codec.layout}
    for name, spec in codec.layout.items():
        maximum = spec["maximum"]
        assert codec.decode(codec.encode(dict(zero, **{name: maximum})))[name] == maximum
        passed += 1
        for value in (-1, maximum + 1, True):
            try:
                codec.encode(dict(zero, **{name: value}))
            except ValueError:
                passed += 1
            else:
                raise AssertionError("invalid field accepted")
    for value in (-1, 1 << 64, True):
        try:
            codec.decode(value)
        except ValueError:
            passed += 1
        else:
            raise AssertionError("invalid uint64 accepted")
    for fields in ({}, dict(zero, UNKNOWN=0)):
        try:
            codec.encode(fields)
        except ValueError:
            passed += 1
        else:
            raise AssertionError("invalid field set accepted")
    return {"passed": passed, "origin": "synthetic codec range checks",
            "wrapper_policy": "reject out-of-range; original Register.__setattr__ masks to field width"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-root", required=True, type=Path)
    parser.add_argument("--send-root", required=True, type=Path)
    parser.add_argument("--receive-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    codec = CommunitySEPCodec(args.artifact_root / "sources" / ("m1n1-" + PIN))
    result = check_saved_messages(codec, args.send_root, args.receive_root)
    result.update(status="PASS", source=codec.source, layout=codec.layout,
                  range_checks=check_ranges(codec), target_instructions_executed=0,
                  hardware_operations=0,
                  scope="message codec integration; boot/shared-memory/ASC/endpoint discovery not executed")
    args.output.mkdir(parents=True, exist_ok=True)
    output = args.output / "checks.json"
    if output.exists():
        raise FileExistsError(output)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], **result["summary"],
                      "range_checks": result["range_checks"]["passed"], "output": str(output)}))


if __name__ == "__main__":
    main()
