"""Finite AppleAVD revision selector, using the already accepted locator output.

No vector scan/extraction or old tests are repeated. Target-specific addresses
below are source anchors, not a portable Mac/iPad ABI. No MMIO is performed.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct

import capstone

from locate import checked, instruction_record, map_va

PC_BASE = 0xFFFFFE0000000000


def pc(low):
    return PC_BASE + low


# final revision -> factory call PC, wrapper ctor, AP communication ctor,
# firmware descriptor ctor, previously located firmware file offset.
ROUTES = {
    0xC: (0x896668C, 0x89C40E8, 0x897C744, 0x8923844, 0x155620),
    0xD: (0x896668C, 0x89C40E8, 0x897C744, 0x8923844, 0x155620),
    0xE: (0x89669C8, 0x8931C5C, 0x89A82EC, 0x88FD760, 0x14D370),
    0x10: (0x89669C8, 0x8931C5C, 0x89A82EC, 0x88FD760, 0x14D370),
    0x15: (0x8966A34, 0x8982164, 0x897BD14, 0x895AC90, 0x15C320),
    0x1A: (0x8966A54, 0x895B050, 0x8993E58, 0x89A8DD8, 0x199800),
    0x1C: (0x8966A74, 0x89B2F68, 0x898BC80, 0x89C448C, 0x1B2430),
    0x134: (0x8966AAC, 0x89815DC, 0x8940BE0, 0x8991F6C, 0x173360),
    0x144: (0x8966A90, 0x8981974, 0x899DE60, 0x89A3644, 0x185A60),
    0x198: (0x89669A8, 0x899F36C, 0x89D90C4, 0x89CAA6C, 0x1BB2A0),
    0x1A0: (0x896680C, 0x89233DC, 0x89A6580, 0x89C2D00, 0x1A3A40),
    0x1A1: (0x896680C, 0x89233DC, 0x89A6580, 0x89C2D00, 0x1A3A40),
    0x1A8: (0x8966A14, 0x895466C, 0x899B2E0, 0x8981D8C, 0x1638B0),
}


def u32_input(value, name):
    if not isinstance(value, int) or not 0 <= value < 1 << 32:
        raise ValueError(name + " must be an explicit uint32")
    return value


def select_revision(revision):
    """Entry 8966634: caller has reached factory with this+a8 absent.

    Revision is the *final* this+1b0 field, not raw DT avd-version or SoC ID.
    Unknown revisions never select the first packaged firmware.
    """
    u32_input(revision, "final revision")
    route = ROUTES.get(revision)
    if route is None:
        direct_failure = revision in (0x12D, 0x13C, 0x148, 0x190, 0x191, 0x192, 0x194)
        return dict(status="no_new_firmware_constructor", final_revision=revision,
            stop_pc=pc(0x8966C08 if direct_failure else 0x8966BD8),
            note="Default path can reuse this+a8; finite selector entry requires it absent.")
    call, wrapper, apcomm, descriptor, firmware = route
    return dict(status="selected", final_revision=revision, factory_call_pc=pc(call),
        wrapper_constructor=pc(wrapper), apcomm_constructor=pc(apcomm),
        descriptor_constructor=pc(descriptor), firmware_file_offset=firmware)


def select_h16(avd_version_bytes, soc_generation_bytes, *, mmio_word=None, map_getter_x25=None):
    """The observed version-4 / soc-generation[2]=='6' producer only.

    map_getter_x25 is the actual returned x25 value, NOT silently DT reg base.
    MMIO input is the raw little-endian uint32 read at mapped_base+0x1100000.
    """
    if not avd_version_bytes or len(soc_generation_bytes) < 3:
        raise ValueError("missing avd-version byte0 or soc-generation byte2")
    if avd_version_bytes[0] != 4 or soc_generation_bytes[2] != ord("6"):
        return dict(status="producer_outside_h16_scope")
    if mmio_word is not None:
        u32_input(mmio_word, "MMIO word")
    if map_getter_x25 is not None and not 0 <= map_getter_x25 < 1 << 64:
        raise ValueError("map_getter_x25 must be uint64")
    special = {0x3A0000000: 0x1A0, 0x280000000: 0x1A1}
    # Raw MMIO is still read by the original initialization path even where
    # selection is algebraically independent of its value.
    needs = []
    if mmio_word is None and map_getter_x25 is None:
        needs = ["mmio_word_at_mapped_base_plus_0x1100000", "map_getter_x25_if_low16_is_0x10"]
    elif mmio_word is None and map_getter_x25 in special:
        needs = ["mmio_word_at_mapped_base_plus_0x1100000"]
    elif mmio_word is not None and mmio_word & 0xFFFF == 0x10 and map_getter_x25 is None:
        needs = ["map_getter_x25"]
    if needs:
        revisions = [0x198, special[map_getter_x25]] if map_getter_x25 in special else [0x198, 0x1A0, 0x1A1]
        return dict(status="needs_runtime_input", required=needs,
            initial_revision=0x198, possible_final_revisions=revisions,
            possible_firmware_file_offsets=[0x1BB2A0, 0x1A3A40])
    revision = 0x198
    if mmio_word is not None and mmio_word & 0xFFFF == 0x10:
        revision = special.get(map_getter_x25, revision)
    result = select_revision(revision)
    result.update(initial_revision=0x198, mmio_word=mmio_word, map_getter_x25=map_getter_x25,
        mmio_reads_executed=False, actual_init_still_requires_mmio_reads=[0x1100000, 0x1100004])
    return result


def branch_target(word, address):
    if word & 0x7C000000 != 0x14000000:
        return None
    imm = word & 0x3FFFFFF
    if imm & 1 << 25:
        imm -= 1 << 26
    return address + imm * 4


def normalize_thunk(data, image, address):
    """Only BTI c followed immediately by an unconditional B is transparent."""
    off = map_va(image, address, 8)
    first, second = struct.unpack("<II", checked(data, off, 8))
    if first == 0xD503245F and second & 0xFC000000 == 0x14000000:
        return branch_target(second, address + 4)
    return address


def read_function(data, image, entry, limit=0x200):
    off = map_va(image, entry, limit)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    records = []
    for insn in md.disasm(checked(data, off, limit), entry):
        records.append(instruction_record(insn))
        if insn.mnemonic in ("retab", "retaa", "ret"):
            return records
    raise ValueError(f"no bounded function RET at {entry:#x}")


def direct_callee_chain(data, image, start, descriptor, max_depth=2):
    """Only deterministic constructor links; do not enter allocator/base calls."""
    chain = []
    current = start
    for _ in range(max_depth + 1):
        body = read_function(data, image, current)
        # A constructor's descriptor path stores a returned pointer at +8 or
        # +5b0, immediately after the relevant call. Other callees stay opaque.
        links = []
        for i, rec in enumerate(body[:-1]):
            if rec["mnemonic"] != "bl":
                continue
            nxt = body[i + 1]
            if nxt["mnemonic"] != "str" or not (
                    nxt["operands"].endswith(", #8]") or nxt["operands"].endswith(", #0x5b0]")):
                continue
            target = branch_target(int.from_bytes(bytes.fromhex(rec["bytes"]), "little"), rec["address"])
            links.append(dict(call_pc=rec["address"], call_target=target,
                normalized_target=normalize_thunk(data, image, target),
                result_store=nxt))
        chain.append(dict(entry=current, instructions=body, relevant_links=links))
        if current == descriptor:
            return chain
        if len(links) != 1:
            raise ValueError(f"ambiguous constructor link at {current:#x}")
        current = links[0]["normalized_target"]
    raise ValueError("descriptor outside authorized constructor depth")


def evidence(data, previous, dt):
    """Read only explicit code windows and tables; no AppleAVD section scan."""
    image = previous["image"]
    def window(start, end):
        start, end = pc(start), pc(end)
        off = map_va(image, start, end - start)
        md = capstone.Cs(capstone.CS_ARCH_ARM64, 0)
        raw = checked(data, off, end - start)
        return dict(start=start, end=end, file_offset=off, raw_hex=raw.hex(),
                    instructions=[instruction_record(i) for i in md.disasm(raw, start)])
    # Existing locator bytes bind this code inspection without a second full
    # image hash or firmware re-extraction. Stop on any changed observed word.
    for c in previous["candidates"]:
        for r in c["references"]:
            for insn in r["a64_instructions"]:
                off = map_va(image, insn["address"], 4)
                if checked(data, off, 4).hex() != insn["bytes"]:
                    raise ValueError("target code differs from accepted locator evidence")
    jump_off = map_va(image, pc(0x8966D78), 17 * 4)
    jumps = list(struct.unpack("<17i", checked(data, jump_off, 68)))
    # Derive the low-revision route entries from the actual signed jump table.
    expected = {0xC: 0x8966674, 0xD: 0x8966674, 0xE: 0x89669B0,
                0x10: 0x89669B0, 0x15: 0x8966A1C, 0x1A: 0x8966A3C, 0x1C: 0x8966A5C}
    for rev, target in expected.items():
        if pc(0x8966668) + jumps[rev - 0xC] != pc(target):
            raise ValueError("revision jump table changed")
    routes = []
    for route in dict.fromkeys(ROUTES.values()):
        call, wrapper, apcomm, descriptor, blob = route
        word = struct.unpack("<I", checked(data, map_va(image, pc(call), 4), 4))[0]
        target = branch_target(word, pc(call))
        if word & 0xFC000000 != 0x94000000 or normalize_thunk(data, image, target) != pc(wrapper):
            raise ValueError("factory constructor call changed")
        chain = direct_callee_chain(data, image, pc(wrapper), pc(descriptor))
        if [x["entry"] for x in chain] != [pc(wrapper), pc(apcomm), pc(descriptor)]:
            raise ValueError("constructor chain changed")
        old = next(c for c in previous["candidates"] if c["file_offset"] == blob)
        descriptor_body = chain[-1]["instructions"]
        pointer_pc = next(r["pc"] for r in old["references"] if r["status"] == old["status"])
        if not any(i["address"] == pointer_pc for i in descriptor_body):
            raise ValueError("constructor does not contain accepted firmware pointer")
        routes.append(dict(factory_call_pc=pc(call), factory_call_target=target,
            firmware_file_offset=blob, firmware_size=old["size"], firmware_sha256=old["sha256"],
            constructor_chain=chain))
    selected = []
    for node in dt["nodes"]:
        wanted = ({"avd-version", "reg"} if node["path"] == "/device-tree/arm-io/avd" else
                  {"soc-generation"} if node["path"] == "/device-tree/arm-io" else set())
        for prop in node["properties"]:
            if prop["name"] in wanted:
                selected.append(dict(path=node["path"], **prop))
    avd = next(bytes.fromhex(x["raw_hex"]) for x in selected if x["name"] == "avd-version")
    soc = next(bytes.fromhex(x["raw_hex"]) for x in selected if x["name"] == "soc-generation")
    return dict(target_identity=previous["target_identity"],
        scope="One revision factory in AppleAVD::start; constructor links and pure BTI+B thunks only. No MMIO upstream traversal.",
        code_windows=[window(0x8964E10, 0x8964E98), window(0x89651F0, 0x89652EC),
            window(0x896548C, 0x89654E8), window(0x8965738, 0x8965854),
            window(0x8965930, 0x8965940), window(0x8965A14, 0x8965A54),
            window(0x8965B28, 0x8965B68), window(0x8966168, 0x8966170),
            window(0x8966634, 0x8966AB8), window(0x8966BD8, 0x8966C34),
            window(0x897376C, 0x89737EC)],
        revision_jump_table=dict(address=pc(0x8966D78), raw_hex=checked(data, jump_off, 68).hex(),
            targets=[pc(0x8966668) + n for n in jumps]),
        h16_soc_table=dict(address=pc(0x8966CBC), raw_hex=checked(data,
            map_va(image, pc(0x8966CBC), 20), 20).hex()),
        dt_observations=selected, routes=routes,
        target_static_dt_projection=select_h16(avd, soc),
        required_runtime_fields=dict(mmio_word="uint32 at mapped AVD base + 0x1100000; consumed low16",
            read_side_effect="uint32 at mapped base + 0x1100004 is also read (destination WZR)",
            map_getter_x25="Return of 86682e0 at 896474c, kept in X25; only needed for low16=0x10",
            map_getter_binding="Not equated to archive DT reg physical base; virtual accessor unresolved"),
        limitations=["Build-time DT projection, not live IORegistry or hardware selection observation",
            "Selector models choice only; allocator/PAC/logging/constructors/firmware do not execute",
            "No codec argument is read by the observed revision factory",
            "Final revision selector entry presumes this+a8 absent; existing objects can bypass it"])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", type=Path, required=True)
    ap.add_argument("--locator-observations", type=Path, required=True)
    ap.add_argument("--devicetree", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--mmio-word", type=lambda x: int(x, 0))
    ap.add_argument("--map-getter-x25", type=lambda x: int(x, 0))
    args = ap.parse_args()
    previous = json.loads(args.locator_observations.read_text(encoding="utf-8"))
    dt = json.loads(args.devicetree.read_text(encoding="utf-8"))
    if args.kernel.stat().st_size != previous["target_identity"]["size"]:
        raise ValueError("target size changed")
    result = evidence(args.kernel.read_bytes(), previous, dt)
    props = result["dt_observations"]
    avd = next(bytes.fromhex(x["raw_hex"]) for x in props if x["name"] == "avd-version")
    soc = next(bytes.fromhex(x["raw_hex"]) for x in props if x["name"] == "soc-generation")
    result["explicit_input_projection"] = select_h16(avd, soc,
        mmio_word=args.mmio_word, map_getter_x25=args.map_getter_x25)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "selector-observations.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(dict(routes=len(result["routes"]),
        target_static_dt_projection=result["target_static_dt_projection"],
        explicit_input_projection=result["explicit_input_projection"]), indent=2))


if __name__ == "__main__":
    main()
