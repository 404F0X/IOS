"""Exactly two new accessor/selector cases; previous checks are not invoked."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from accessor import LOCK_POINTER, MAP_METHOD, State, blend, select_h16_from_state


def fixture():
    # Synthetic addresses and explicit authentication inputs. This is a local
    # wrapper protocol fixture, not a recovered runtime object snapshot.
    driver, map_obj, map_vt = 0x100000, 0x110000, 0x120000
    descriptor, desc_vt, method = 0x130000, 0x140000, 0x150000
    lock, thread, ranges = 0x160000, 0x170000, 0x180000
    obj = dict(provenance="synthetic wrapper protocol fixture; descriptor service is synthetic",
        driver_this=driver, tpidr_el1=thread, memory=[], authentications=[], services=[])
    def put(address, width, value):
        obj["memory"].append(dict(address=address, data_hex=value.to_bytes(width, "little").hex()))
    for address, value in [(driver + 0x100, map_obj), (map_obj, map_vt),
            (map_vt + 0x80, MAP_METHOD), (map_obj + 0x10, descriptor),
            (map_obj + 0x20, 0x1234), (descriptor, desc_vt), (desc_vt + 0x98, method),
            (LOCK_POINTER, lock), (lock + 0x18, 0), (lock + 8, 0),
            (descriptor + 0x200, ranges), (ranges, 0x39FFFEDCC)]:
        put(address, 8, value)
    put(lock + 0x20, 4, 0)
    put(thread + 0x4A0, 4, 0x12345678)
    for key, raw, modifier, result in [
            ("DA", map_vt, blend(map_obj, 0xCDA1), map_vt),
            ("IA", MAP_METHOD, blend(map_vt + 0x80, 0xACFE), MAP_METHOD),
            ("DA", desc_vt, blend(descriptor, 0xCDA1), desc_vt),
            ("IA", method, blend(desc_vt + 0x98, 0x649A), method)]:
        obj["authentications"].append(dict(key=key, raw=raw, modifier=modifier, result=result))
    return obj


def run_checks(output):
    obj = fixture()
    state = State.from_json(obj)
    def synthetic_descriptor(st, event):
        assert event["role"] == "descriptor_getPhysicalSegment"
        assert event["args"] == [0x130000, 0x1234, 0, 0]
        # Explicit synthetic service calculation, not target descriptor code.
        ranges = st.load(event["args"][0] + 0x200, 8, None)
        return st.load(ranges, 8, None) + event["args"][1]
    state.service_provider = synthetic_descriptor
    normal = select_h16_from_state(b"\4\0\0\0", b"H16\0", state, mmio_word=0x10)
    assert normal["status"] == "accessor_returned"
    assert normal["x25"] == 0x3A0000000
    assert normal["selection"]["final_revision"] == 0x1A0
    assert normal["selection"]["firmware_file_offset"] == 0x1A3A40
    assert int.from_bytes(bytes(state.memory[0x160020 + i] for i in range(4)), "little") == 0
    assert int.from_bytes(bytes(state.memory[0x160018 + i] for i in range(8)), "little") == 0
    assert [e["width"] for e in state.trace if e["op"] == "cas"] == [8, 4]
    assert [e["value"] for e in state.trace if e["op"] == "caller_move"] == [0x3A0000000]
    # Same explicit state, but descriptor service absent: the method call is
    # reported with its actual ABI and no X25/firmware is fabricated.
    missing_state = State.from_json(obj)
    missing = select_h16_from_state(b"\4\0\0\0", b"H16\0", missing_state, mmio_word=0x10)
    assert missing["status"] == "needs_accessor_state"
    assert missing["required"]["kind"] == "service"
    assert missing["required"]["args"] == [0x130000, 0x1234, 0, 0]
    assert missing["required"]["pc"] == 0xFFFFFE000865DE48
    assert "x25" not in missing and "selection" not in missing
    assert not any(e["op"] == "caller_move" for e in missing_state.trace)
    result = dict(passed=2, cases=[dict(name="normal_wrapper_to_h16_with_synthetic_descriptor",
        result=normal), dict(name="missing_descriptor_service_stops_at_exact_ABI", result=missing)])
    output.mkdir(parents=True, exist_ok=True)
    (output / "checks.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "synthetic-state.json").write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    print("2 new accessor/selector cases passed")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", required=True, type=Path)
    run_checks(ap.parse_args().output)
