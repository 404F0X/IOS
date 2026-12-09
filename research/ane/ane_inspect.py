"""Inspect target ANE firmware; download only its ZIP ranges when requested."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import urllib.request
import uuid
import zlib

MEMBER = "Firmware/ane/h16_ane_fw_leto_j7x.im4p"


def read_range(url: str, start: int, size: int, receipt: list) -> bytes:
    request = urllib.request.Request(url, headers={"Range": f"bytes={start}-{start+size-1}"})
    with urllib.request.urlopen(request, timeout=40) as response:
        content_range = response.headers.get("Content-Range", "")
        if response.status != 206 or not content_range.startswith(f"bytes {start}-{start+size-1}/"):
            raise ValueError(f"server rejected bounded range: {response.status} {content_range}")
        data = response.read(size + 1)
    if len(data) != size:
        raise ValueError(f"range length {len(data)} != {size}")
    receipt.append({"start": start, "size": size, "content_range": content_range})
    return data


def acquire(project: Path, output: Path) -> tuple[bytes, dict]:
    inventory = json.loads((project / "firmware/firmware-inventory.json").read_text(encoding="utf-8-sig"))
    entry = inventory["central_directory"][MEMBER]
    requests: list[dict] = []
    header = read_range(inventory["url"], entry["offset"], 30, requests)
    if header[:4] != b"PK\x03\x04":
        raise ValueError("wrong local ZIP header")
    flags, method = struct.unpack_from("<HH", header, 6)
    if flags & 1 or method != entry["method"]:
        raise ValueError("encrypted ZIP member or inconsistent method")
    name_size, extra_size = struct.unpack_from("<HH", header, 26)
    local_name = read_range(inventory["url"], entry["offset"] + 30, name_size, requests)
    if local_name.decode("utf-8") != MEMBER:
        raise ValueError("ZIP local filename differs from manifest member")
    data_start = entry["offset"] + 30 + name_size + extra_size
    compressed = read_range(inventory["url"], data_start, entry["compressed"], requests)
    if method == 8:
        data = zlib.decompress(compressed, -15)
    elif method == 0:
        data = compressed
    else:
        raise ValueError(f"unsupported ZIP method {method}")
    if len(data) != entry["size"] or zlib.crc32(data) & 0xffffffff != entry["crc32"]:
        raise ValueError("ZIP size/CRC mismatch")
    output.write_bytes(data)
    return data, {"url": inventory["url"], "member": MEMBER, "zip_crc_verified": True, "requests": requests}


def tlv(data: bytes, offset: int, end: int) -> tuple[int, int, int]:
    if offset + 2 > end:
        raise ValueError("truncated DER header")
    tag, length = data[offset], data[offset + 1]
    cursor = offset + 2
    if length & 0x80:
        count = length & 0x7f
        if not count or count > 8 or cursor + count > end:
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[cursor:cursor + count], "big")
        cursor += count
    if cursor + length > end:
        raise ValueError("DER value exceeds container")
    return tag, cursor, cursor + length


def im4p(data: bytes) -> tuple[bytes, dict]:
    tag, start, end = tlv(data, 0, len(data))
    if tag != 0x30 or end != len(data):
        raise ValueError("expected exactly one DER sequence")
    fields = []
    while start < end:
        tag, value_start, next_offset = tlv(data, start, end)
        fields.append((tag, value_start, next_offset))
        start = next_offset
    if len(fields) < 4 or [x[0] for x in fields[:4]] != [0x16, 0x16, 0x16, 0x04]:
        raise ValueError("unexpected IM4P fields")
    strings = [data[a:b].decode("ascii") for _, a, b in fields[:3]]
    if strings[0] != "IM4P" or strings[1] != "anef":
        raise ValueError(f"unexpected container {strings[:2]}")
    _, a, b = fields[3]
    return data[a:b], {"strings": strings, "payload_offset": a, "payload_size": b-a,
                        "extra_fields": [{"tag": t, "offset": s, "size": e-s} for t, s, e in fields[4:]]}


def macho(data: bytes) -> dict | None:
    if data[:4] != b"\xcf\xfa\xed\xfe":
        return None
    if len(data) < 32:
        raise ValueError("truncated Mach-O header")
    _, cpu, subtype, filetype, count, command_size, flags, _ = struct.unpack_from("<8I", data)
    command_end = 32 + command_size
    if command_end > len(data):
        raise ValueError("Mach-O load commands exceed payload")
    result = {"bits": 64, "cpu_type": hex(cpu), "cpu_subtype": hex(subtype), "filetype": filetype,
              "command_count": count, "flags": hex(flags), "segments": [], "uuid": [],
              "symbol_table": None, "threads": [], "other_commands": []}
    offset = 32
    for _ in range(count):
        if offset + 8 > command_end:
            raise ValueError("truncated load command")
        cmd, size = struct.unpack_from("<II", data, offset)
        if size < 8 or offset + size > command_end:
            raise ValueError("invalid load command extent")
        if cmd == 0x19:
            if size < 72:
                raise ValueError("short LC_SEGMENT_64")
            _, _, name, va, vs, fo, fs, maximum, initial, sections, segflags = struct.unpack_from("<II16s4Q4I", data, offset)
            if fo + fs > len(data) or size < 72 + sections * 80:
                raise ValueError("segment or sections exceed file")
            result["segments"].append({"name": name.rstrip(b"\0").decode("ascii"), "vmaddr": hex(va),
                                       "vmsize": vs, "fileoff": fo, "filesize": fs, "maxprot": maximum,
                                       "initprot": initial, "sections": sections, "flags": segflags})
        elif cmd == 0x1b:
            if size != 24:
                raise ValueError("invalid UUID command")
            result["uuid"].append(str(uuid.UUID(bytes=data[offset+8:offset+24])))
        elif cmd == 0x2:
            if size != 24:
                raise ValueError("invalid symbol table command")
            symoff, nsyms, stroff, strsize = struct.unpack_from("<4I", data, offset+8)
            if symoff+nsyms*16 > len(data) or stroff+strsize > len(data):
                raise ValueError("symbol or string table exceeds file")
            result["symbol_table"] = dict(symoff=symoff, count=nsyms, stroff=stroff, strsize=strsize)
        elif cmd == 0x5:
            cursor = offset+8
            while cursor < offset+size:
                if cursor+8 > offset+size:
                    raise ValueError("truncated thread state")
                flavor, words = struct.unpack_from("<2I", data, cursor)
                state = cursor+8
                if state+words*4 > offset+size:
                    raise ValueError("thread state exceeds command")
                thread = dict(flavor=flavor, words=words)
                if cpu == 0x100000c and flavor == 6 and words == 68:
                    thread.update(sp=hex(struct.unpack_from("<Q", data, state+248)[0]),
                                  pc=hex(struct.unpack_from("<Q", data, state+256)[0]))
                result["threads"].append(thread)
                cursor = state+words*4
        else:
            result["other_commands"].append({"cmd": hex(cmd), "offset": offset, "size": size})
        offset += size
    if offset != command_end:
        raise ValueError("load command count/size mismatch")
    return result


def inspect(data: bytes) -> tuple[bytes, dict]:
    payload, container = im4p(data)
    encoding = "unchanged"
    decoded = payload
    if payload[:4] in (b"bvx2", b"bvxn", b"bvx-"):
        import lzfse
        decoded = lzfse.decompress(payload)
        encoding = "lzfse"
    parsed = macho(decoded)
    terms = (b"rtkit", b"ane", b"chinook", b"version", b"build", b"leto")
    samples = [{"offset": m.start(), "text": m.group().decode("ascii")}
               for m in re.finditer(rb"[ -~]{8,180}", decoded)
               if any(t in m.group().lower() for t in terms)][:24]
    return decoded, {"container": container, "container_sha256": hashlib.sha256(data).hexdigest(),
                     "compression": encoding, "decoded_size": len(decoded), "decoded_magic": decoded[:32].hex(),
                     "decoded_sha256": hashlib.sha256(decoded).hexdigest(), "macho": parsed, "strings": samples,
                     "stage": "parsed_macho" if parsed else "payload_extracted_format_unresolved"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, required=True, help="local Apple research artifact directory")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    source = args.project / "firmware" / MEMBER
    downloaded = args.output / Path(MEMBER).name
    if source.exists():
        data, acquisition = source.read_bytes(), {"local_source": str(source)}
    elif downloaded.exists():
        data, acquisition = downloaded.read_bytes(), {"local_source": str(downloaded)}
    elif args.download:
        data, acquisition = acquire(args.project, downloaded)
    else:
        raise FileNotFoundError(f"{source}; use --download to acquire this member")
    decoded, result = inspect(data)
    result["acquisition"] = acquisition
    (args.output / "payload.bin").write_bytes(decoded)
    (args.output / "inspection.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"stage": result["stage"], "decoded_size": len(decoded), "macho": result["macho"]}, indent=2))


if __name__ == "__main__":
    main()
