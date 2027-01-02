"""Inspect only new accessor target bytes, then run the explicit state adapter."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct

import capstone

from accessor import State, select_h16_from_state
from locate import checked, instruction_record, macho


REGIONS = [
    (0xFFFFFE0008964748, 12, "4472f0432ff45f9e16ccadd6da1134f714f8433df866449cd9cf928968a0be0f"),
    (0xFFFFFE00086682E0, 56, "23bcb7a402a0bd77385da410e16b0c00f7ce46c32018873d604c481a9efeec24"),
    (0xFFFFFE000865DDA0, 284, "48eef33af348f6b40eab543f25bae46d122972839fe51776a951fe9c31ea34d9"),
]


def inspect_source(data):
    image = macho(data)
    def at(address, width):
        segments = [s for s in image["segments"]
                    if s["va"] <= address and address + width <= s["va"] + s["file_size"]]
        if len(segments) != 1:
            raise ValueError("source address is not uniquely file-backed")
        seg = segments[0]
        off = seg["file_offset"] + address - seg["va"]
        return off, checked(data, off, width)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, 0)
    regions = []
    for address, width, expected in REGIONS:
        off, raw = at(address, width)
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError(f"accessor implementation does not match target bytes at {address:#x}")
        regions.append(dict(address=address, file_offset=off, raw_hex=raw.hex(),
            sha256=expected, instructions=[instruction_record(i) for i in md.disasm(raw, address)]))
    cache_base = next(s["va"] for s in image["segments"] if s["file_offset"] == 0)
    slot = 0xFFFFFE0007A9AAD8
    off, raw = at(slot, 8)
    value = struct.unpack("<Q", raw)[0]
    if value != 0x8011ACFE01659DA0:
        raise ValueError("map vtable slot changed")
    # DYLD_CHAINED_PTR_64_KERNEL_CACHE (format8): authenticated target30,
    # cacheLevel2, diversity16, addrDiv1, key2, next12, auth1.
    method = cache_base + (value & 0x3FFFFFFF)
    return dict(regions=regions, map_vtable_slot=dict(address=slot, file_offset=off,
        raw_hex=raw.hex(), pointer_format=8, cache_base=cache_base, target=method,
        diversity=(value >> 32) & 0xFFFF, address_diversity=(value >> 48) & 1,
        key=(value >> 49) & 3, vtable_address_point=slot - 0x80),
        descriptor_binding="Runtime map+0x10 descriptor and its authenticated vtable+0x98 are required; no descriptor type is selected from archive DT.")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", required=True, type=Path)
    ap.add_argument("--selector-observations", required=True, type=Path)
    ap.add_argument("--state", type=Path)
    ap.add_argument("--mmio-word", type=lambda x: int(x, 0))
    ap.add_argument("--output", required=True, type=Path)
    args = ap.parse_args()
    accepted = json.loads(args.selector_observations.read_text(encoding="utf-8"))
    if args.kernel.stat().st_size != accepted["target_identity"]["size"]:
        raise ValueError("target size differs from accepted selector input")
    source = inspect_source(args.kernel.read_bytes())
    props = accepted["dt_observations"]
    avd = next(bytes.fromhex(p["raw_hex"]) for p in props if p["name"] == "avd-version")
    soc = next(bytes.fromhex(p["raw_hex"]) for p in props if p["name"] == "soc-generation")
    state = State.from_json(json.loads(args.state.read_text(encoding="utf-8"))) if args.state else State()
    result = dict(target_identity=accepted["target_identity"], source=source,
        dt_input_origin="Previously decoded archive DT, not a live hardware observation",
        input_files=dict(kernel=str(args.kernel), selector_observations=str(args.selector_observations),
                         state=str(args.state) if args.state else None),
        result=select_h16_from_state(avd, soc, state, mmio_word=args.mmio_word))
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "accessor-observations.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(dict(source_regions=len(source["regions"]), result=result["result"]), indent=2))


if __name__ == "__main__":
    main()
