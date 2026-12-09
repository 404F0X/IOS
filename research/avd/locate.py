"""Read-only AppleAVD fileset / embedded Cortex-M firmware locator.

Mach-O field decoding follows vm-vfs-upl/evidence/target/analyze.py and
anchors.py. Those scripts have write-on-import behavior, so their field schema
is adapted here, with container-absolute fileset offsets and checked bounds.
Only the AppleAVD image's sections are searched. No guest code is executed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

import capstone
from capstone import arm, arm64

MASK64 = (1 << 64) - 1


def checked(data, offset, size):
    if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
        raise ValueError(f"range outside file: {offset:#x}+{size:#x}")
    return data[offset:offset + size]


def cstring(data, offset, end):
    checked(data, offset, end - offset)
    stop = data.find(b"\0", offset, end)
    if stop < 0:
        raise ValueError("unterminated Mach-O string")
    return data[offset:stop].decode("ascii")


def macho(data, base=0):
    """Offsets in this MH_FILESET are absolute in the encompassing file."""
    header = struct.unpack("<8I", checked(data, base, 32))
    if header[0] != 0xFEEDFACF or header[1] != 0x100000C:
        raise ValueError("expected little-endian ARM64 Mach-O")
    count, size = header[4:6]
    if not 0 < count <= 4096:
        raise ValueError("invalid command count")
    checked(data, base + 32, size)
    cursor, end = base + 32, base + 32 + size
    image = dict(header_offset=base, cpu_type=header[1], cpu_subtype=header[2],
                 filetype=header[3], segments=[], sections=[], entries=[])
    for _ in range(count):
        cmd, length = struct.unpack("<II", checked(data, cursor, 8))
        if length < 8 or length % 8 or cursor + length > end:
            raise ValueError("invalid load command")
        if cmd == 0x19:
            if length < 72:
                raise ValueError("short segment")
            name, va, vsize, off, fsize, maxprot, prot, nsect, flags = struct.unpack(
                "<16sQQQQIIII", checked(data, cursor + 8, 64))
            if length != 72 + nsect * 80 or fsize > vsize:
                raise ValueError("invalid segment")
            checked(data, off, fsize)
            seg = dict(name=name.rstrip(b"\0").decode(), va=va, vsize=vsize,
                       file_offset=off, file_size=fsize, protection=prot)
            image["segments"].append(seg)
            for j in range(nsect):
                sn, sg, addr, ssize, soff, align, rel, nr, sflags, *rest = struct.unpack(
                    "<16s16sQQ8I", checked(data, cursor + 72 + 80 * j, 80))
                if not va <= addr <= addr + ssize <= va + vsize:
                    raise ValueError("section outside VM segment")
                zero = sflags & 0xFF in (1, 12, 18)
                if not zero and ssize:
                    if not off <= soff <= soff + ssize <= off + fsize:
                        raise ValueError("section outside file segment")
                    checked(data, soff, ssize)
                image["sections"].append(dict(name=sn.rstrip(b"\0").decode(),
                    segment=sg.rstrip(b"\0").decode(), va=addr, size=ssize,
                    file_offset=soff, flags=sflags, zero_fill=zero,
                    executable=bool(prot & 4)))
        elif cmd == 0x80000035:
            if length < 32:
                raise ValueError("short fileset entry")
            va, off, name_offset, reserved = struct.unpack_from("<QQII", data, cursor + 8)
            if not 32 <= name_offset < length:
                raise ValueError("invalid fileset name offset")
            image["entries"].append(dict(id=cstring(data, cursor + name_offset,
                cursor + length), va=va, file_offset=off))
        cursor += length
    if cursor != end:
        raise ValueError("command size mismatch")
    if not any(s["file_offset"] <= base and base + 32 + size <=
               s["file_offset"] + s["file_size"] for s in image["segments"]):
        raise ValueError("header not backed by segment")
    return image


def map_va(image, va, size=1):
    matches = [s["file_offset"] + va - s["va"] for s in image["sections"]
               if not s["zero_fill"] and s["va"] <= va and va + size <= s["va"] + s["size"]]
    if len(matches) != 1:
        raise ValueError(f"VA not uniquely file-backed: {va:#x}")
    return matches[0]


def vector_table(data, offset):
    """Conservative low-code/high-SRAM Cortex-M vector heuristic, not a core ID."""
    v = struct.unpack("<16I", checked(data, offset, 64))
    if v[0] % 8 or not 0x10000000 <= v[0] < 0x40000000:
        return None
    if any(v[x] for x in (7, 8, 9, 10, 13)):
        return None
    handlers = [v[x] for x in (1, 2, 3, 4, 5, 6, 11, 12, 14, 15)]
    if any(not x & 1 or not 0x40 <= x < 0x100000 for x in handlers):
        return None
    return list(v)


def adjacent_refs(data, image):
    """Exact adjacent ADRP+ADD only; no guessing across register clobbers."""
    refs = []
    for section in image["sections"]:
        if not section["executable"] or section["zero_fill"]:
            continue
        start = section["file_offset"]
        for off in range(start, start + section["size"] - 7, 4):
            word, add = struct.unpack_from("<II", data, off)
            if word & 0x9F000000 != 0x90000000 or add & 0xFFC00000 != 0x91000000:
                continue
            reg = word & 31
            if (add >> 5) & 31 != reg:
                continue
            imm = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
            if imm & (1 << 20):
                imm -= 1 << 21
            pc = section["va"] + off - start
            address = (((pc & ~4095) + (imm << 12)) + ((add >> 10) & 4095)) & MASK64
            refs.append(dict(pc=pc, file_offset=off, address=address,
                             destination_register=add & 31))
    return refs


def instruction_record(insn):
    return dict(address=insn.address, bytes=insn.bytes.hex(),
                mnemonic=insn.mnemonic, operands=insn.op_str)


def pointer_length_record(data, image, ref, a64):
    """Recognize the observed straight-line pointer and adjacent 8B field setup.

    This is descriptor initialization, not proof of runtime upload. Decoding
    stops at control flow. No propagated register value crosses unknown writes.
    """
    off, pc = ref["file_offset"], ref["pc"]
    code = list(a64.disasm(checked(data, off, 96), pc))
    trace = []
    for insn in code:
        trace.append(instruction_record(insn))
        if insn.mnemonic in ("b", "bl", "br", "blr", "ret", "retab", "retaa"):
            break
    if len(code) < 3 or code[2].id != arm64.ARM64_INS_STR:
        return None, trace
    ops = code[2].operands
    if (len(ops) != 2 or ops[0].type != arm64.ARM64_OP_REG or
            ops[1].type != arm64.ARM64_OP_MEM or ops[1].mem.index or code[2].writeback or
            code[2].reg_name(ops[0].reg) != f"x{ref['destination_register']}"):
        return None, trace
    dest_base, dest_disp = ops[1].mem.base, ops[1].mem.disp
    for i, insn in enumerate(code[3:], 3):
        if insn.mnemonic in ("b", "bl", "br", "blr", "ret", "retab", "retaa"):
            break
        if dest_base in insn.regs_access()[1]:
            break
        # Exact adjacent ADRP; LDR Dn,[same base,#imm]; STR Dn,[object,#disp+8].
        if insn.id != arm64.ARM64_INS_ADRP or i + 2 >= len(code):
            continue
        load, store = code[i + 1:i + 3]
        a, l, s = insn.operands, load.operands, store.operands
        if (load.id != arm64.ARM64_INS_LDR or store.id != arm64.ARM64_INS_STR or
            len(l) != 2 or len(s) != 2 or l[1].type != arm64.ARM64_OP_MEM or
            s[1].type != arm64.ARM64_OP_MEM or l[1].mem.base != a[0].reg or
            l[1].mem.index or s[1].mem.index or
            not load.reg_name(l[0].reg).startswith("d") or
            l[0].reg != s[0].reg or s[1].mem.base != dest_base or
            s[1].mem.disp != dest_disp + 8):
            continue
        source_va = (a[1].imm + l[1].mem.disp) & MASK64
        try:
            source_off = map_va(image, source_va, 8)
        except ValueError:
            continue
        size, unknown = struct.unpack("<II", checked(data, source_off, 8))
        return dict(pointer_store_pc=code[2].address,
            pointer_object_register=code[2].reg_name(dest_base),
            pointer_field_offset=dest_disp, metadata_field_offset=dest_disp + 8,
            metadata_va=source_va, metadata_file_offset=source_off,
            metadata_load_pc=load.address, metadata_store_pc=store.address,
            metadata_raw=checked(data, source_off, 8).hex(),
            declared_size=size, opaque_high_word=unknown), trace
    return None, trace


def thumb_reset(data, offset, bound, vectors, thumb):
    reset = vectors[1] & ~1
    if reset + 64 > bound:
        return dict(valid=False, reason="reset outside candidate bound")
    code = list(thumb.disasm(checked(data, offset + reset, 64), reset))
    result = dict(reset_offset=reset, instructions=[instruction_record(i) for i in code],
                  valid=False, matching_size_constant=False)
    # Independently check Thumb startup and its MOVW/MOVT full-size constant.
    if len(code) < 8 or code[0].mnemonic != "push" or "lr" not in code[0].op_str:
        return result
    for i, insn in enumerate(code[:-1]):
        nxt = code[i + 1]
        # Capstone 5 reports the MOVW alias with ARM_INS_MOV, unlike MOVT.
        if insn.mnemonic == "movw" and nxt.id == arm.ARM_INS_MOVT:
            a, b = insn.operands, nxt.operands
            if a[0].reg == b[0].reg:
                value = a[1].imm | (b[1].imm << 16)
                if value == bound:
                    result.update(matching_size_constant=True, size_constant=value,
                                  size_constant_instruction=insn.address)
    branches = [i.operands[0].imm for i in code if i.id == arm.ARM_INS_BL and
                i.operands[0].type == arm.ARM_OP_IMM]
    result["direct_bl_targets"] = branches
    result["valid"] = bool(branches and all(0 <= x < bound for x in branches))
    return result


def classify(vectors, record, thumb, containing_bytes, next_vector_distance):
    """No string or single heuristic can promote a candidate to bounded firmware."""
    if record is None:
        return "unconfirmed_vector_candidate"
    size = record["declared_size"]
    fits = (64 <= size <= min(containing_bytes, next_vector_distance, 1024 * 1024)
            and all((x & ~1) < size for x in vectors[1:] if x))
    if fits and thumb.get("valid") and thumb.get("matching_size_constant"):
        return "statically_bounded_cortex_m_firmware"
    return "unconfirmed_vector_candidate"


def analyze(data, identity, extract_dir=None):
    outer = macho(data)
    if outer["filetype"] != 12:
        raise ValueError("not MH_FILESET")
    matches = [e for e in outer["entries"] if e["id"] == "com.apple.driver.AppleAVD"]
    if len(matches) != 1:
        raise ValueError("AppleAVD fileset entry not unique")
    entry = matches[0]
    image = macho(data, entry["file_offset"])
    if image["filetype"] != 11:
        raise ValueError("AppleAVD not MH_KEXT_BUNDLE")
    if not any(s["va"] + entry["file_offset"] - s["file_offset"] == entry["va"]
               for s in image["segments"] if s["file_offset"] <= entry["file_offset"] <
               s["file_offset"] + s["file_size"]):
        raise ValueError("fileset entry disagrees with image mapping")
    refs = adjacent_refs(data, image)
    a64 = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    a64.detail = True
    thumb = capstone.Cs(capstone.CS_ARCH_ARM,
                        capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    thumb.detail = True
    candidates, anchors = [], []
    for section in image["sections"]:
        if section["zero_fill"] or section["executable"]:
            continue
        start, size = section["file_offset"], section["size"]
        body = checked(data, start, size)
        if section["name"] == "__cstring":
            for m in re.finditer(rb"[ -~]{4,}", body):
                if re.search(rb"Firmware|CAvdMcpu|avd-version|AppleAVD::start", m.group()):
                    va = section["va"] + m.start()
                    anchors.append(dict(text=m.group().decode(), file_offset=start + m.start(),
                        va=va, direct_references=[r for r in refs if r["address"] == va]))
        # Only non-executable regular constant sections, not auth pointer tables.
        if section["segment"] != "__TEXT" or section["name"] != "__const":
            continue
        found = [(o, vector_table(data, o)) for o in range(start, start + size - 63, 4)]
        found = [(o, v) for o, v in found if v]
        for index, (off, vectors) in enumerate(found):
            va = section["va"] + off - start
            next_distance = found[index + 1][0] - off if index + 1 < len(found) else start + size - off
            row = dict(file_offset=off, va=va, section=section["segment"] + "," + section["name"],
                vector_words=vectors, vector_bytes=checked(data, off, 64).hex(),
                next_vector_distance=next_distance, references=[], status="unconfirmed_vector_candidate")
            for ref in [r for r in refs if r["address"] == va]:
                record, trace = pointer_length_record(data, image, ref, a64)
                t = thumb_reset(data, off, record["declared_size"], vectors, thumb) if (
                    record and 64 <= record["declared_size"] <= min(start + size - off, next_distance)) else {}
                status = classify(vectors, record, t, start + size - off, next_distance)
                row["references"].append(dict(**ref, descriptor=record, a64_instructions=trace,
                                               thumb_startup=t, status=status))
                if status == "statically_bounded_cortex_m_firmware":
                    n = record["declared_size"]
                    if "size" in row and row["size"] != n:
                        raise ValueError("conflicting firmware bounds")
                    row.update(status=status, size=n, end_file_offset=off + n,
                               sha256=hashlib.sha256(checked(data, off, n)).hexdigest())
            if extract_dir and row["status"] == "statically_bounded_cortex_m_firmware":
                name = f"avd-cortex-m-{off:08x}-{row['size']:x}.bin"
                (extract_dir / name).write_bytes(checked(data, off, row["size"]))
                row["extracted_file"] = name
            candidates.append(row)
    return dict(target_identity=identity, fileset_entry=entry, image=image,
        hal_scope=dict(separate_avd_hal_fileset_ids=[e["id"] for e in outer["entries"]
            if "avd" in e["id"].lower() and "hal" in e["id"].lower()],
            note="Only AppleAVD sections inspected; CAvdMcpu names are internal string anchors, not hardware selection proof."),
        driver_architecture="Mach-O ARM64; subtype low24=2 (arm64e), high bits retained",
        firmware_architecture="Cortex-M vector/Thumb M-class compatible; exact Cortex-M3 core is not encoded here",
        anchors=anchors, candidates=candidates,
        limits=["Static storage boundaries, no runtime upload/load-map or active T8132 variant selection proof",
                "No firmware function behavior implementation, emulation, boot or device IO",
                "Metadata high word remains opaque; not labeled CRC or version",
                "Adjacent ADRP+ADD references only; indirect/non-adjacent references may be absent"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-root", type=Path,
                        help="existing apple-m4-ipados-17.6.1-20261202 artifact directory")
    parser.add_argument("--kernel", type=Path, help="explicit existing decoded kernelcache.macho")
    parser.add_argument("--identity", type=Path, help="existing binary-identity.json; defaults beside kernel")
    parser.add_argument("--output", type=Path, required=True, help="generated observations/extract directory")
    parser.add_argument("--extract", action="store_true", help="save structurally bounded small firmware blobs")
    args = parser.parse_args()
    if args.kernel is None:
        if args.artifact_root is None:
            parser.error("provide --artifact-root or --kernel")
        args.kernel = args.artifact_root / "vm-vfs-upl/evidence/target/kernelcache.macho"
    if args.identity is None:
        args.identity = args.kernel.parent / "binary-identity.json"
    output = args.output.resolve()
    # Never overwrite input objects with the generated JSON / extracted bytes.
    if output == args.kernel.resolve() or output == args.identity.resolve():
        parser.error("output must be a directory distinct from inputs")
    data = args.kernel.read_bytes()
    old = json.loads(args.identity.read_text(encoding="utf-8-sig"))
    digest = hashlib.sha256(data).hexdigest()
    if digest != old["macho_sha256"] or len(data) != old["macho_size"]:
        raise ValueError("target differs from existing binary identity")
    identity = dict(path=str(args.kernel.resolve()), size=len(data), sha256=digest,
        darwin_version_strings=old["darwin_version_strings"],
        identity_path=str(args.identity.resolve()), cryptographic_apple_signature_verified=False)
    output.mkdir(parents=True, exist_ok=True)
    result = analyze(data, identity, output if args.extract else None)
    result["tool"] = dict(capstone_version=capstone.__version__,
        parser_basis="target/analyze.py and anchors.py, adapted with checked absolute fileset offsets")
    (output / "observations.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    summary = [dict(file_offset=hex(c["file_offset"]), status=c["status"],
                    size=hex(c["size"]) if "size" in c else None) for c in result["candidates"]]
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(dict(fileset=result["fileset_entry"], firmware=summary), indent=2))


if __name__ == "__main__":
    main()
