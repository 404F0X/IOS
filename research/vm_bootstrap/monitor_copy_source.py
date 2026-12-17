"""Locate the already-written normal BootArgs copy before constructor BL75D50.

Only ordinary saved memory, memory-access journals and public image/region
descriptors are consumed. No exit result or architecture-register journal is
an input. Returned payloads are private in-memory inputs; summaries omit them.
"""
from contextlib import closing
from dataclasses import dataclass, field
import gzip
import json
from pathlib import Path
import struct

from sptm_loader_backing import LoaderBacking

HERE = Path(__file__).resolve().parent
Q = HERE.parents[3]
ROOT = Q / "sptm-boot-entry-targets/new-source-abi/positive/handoff/constructor"
COPY_ROOT = Q / "sptm-entry-slot-copy"
COPY_OFFSET, COPY_BYTES, PUBLIC_R2_BYTES = 0x58258, 0x488, 736
SPTM_RO_OFFSET = 0x4000


def _load(path):
    with gzip.open(path, "rt") as stream:
        return json.load(stream)


def _physical(rows, address, width):
    matches = [pa + address - va for pa, va, pages in rows
               if va and va <= address and address + width <= va + pages * 0x4000]
    if width < 0 or len(matches) != 1:
        raise KeyError(("unresolved normal address", address, width))
    return matches[0]


def copy_location(sptm_ro_va, regions):
    """Return (X1 VA, PA) from the public SPTM-ro start and region rows.

    The 21G101 file's ADR at73684 and ADR X1 at75DF8 both select58258.
    SPTM-ro starts at the file's link offset4000. These offsets are specific
    to the retained firmware; the loader helper verifies both instruction words.
    """
    address = sptm_ro_va - SPTM_RO_OFFSET + COPY_OFFSET
    return address, _physical(regions, address, COPY_BYTES)


def read_copy_source(physical, regions, sptm_ro_va):
    """Read exactly1160 known bytes; physical(PA,width) must not fill gaps."""
    _, address = copy_location(sptm_ro_va, regions)
    value = bytes(physical(address, COPY_BYTES))
    if len(value) != COPY_BYTES:
        raise ValueError(("short BootArgs copy", address + len(value), COPY_BYTES - len(value)))
    return value


def _adr_target(firmware, pc, rd):
    word, = struct.unpack_from("<I", firmware, pc - SPTM_RO_OFFSET)
    if word & 0x9F00001F != 0x10000000 | rd:
        raise ValueError(("expected ordinary ADR", pc))
    displacement = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
    if displacement & (1 << 20):
        displacement -= 1 << 21
    return pc + displacement


def _coverage(saved, address, width):
    positions = set()
    for row in saved["overlays"]:
        lo, hi = max(address, row["address"]), min(address + width, row["address"] + len(row["data"]) // 2)
        positions.update(range(lo - address, hi - address))
    return len(positions)


@dataclass(frozen=True)
class CopySource:
    actor: str
    monitor_base: int
    copy_va: int
    copy_pa: int
    source_va: int
    source_pa: int
    regions: tuple
    data: bytes = field(repr=False)
    summary: dict = field(repr=False)


def load_copy_source(actor="target", *, root=ROOT, copy_root=COPY_ROOT):
    """Query one actor's retained input at75D50, without running any producer.

    ``data[:0x480]`` is available to a separate AP BootArgs consumer. The final
    424 bytes after the public r2 object retain their explicit software-caller
    provenance. Nothing is inferred from the unused public r2 command capacity.
    """
    if actor not in ("target", "C"):
        raise ValueError(actor)
    root, copy_root = Path(root), Path(copy_root)
    case = _load(root / "input.json.gz")
    suffix = "original-input-state.json.gz" if actor == "target" else "C-v1/input-state.json.gz"
    saved = _load(root / suffix)
    base = case["barrier_image_base"]
    pc = saved["frame"]["pc"] if actor == "target" else saved["result"]["stop"]
    if pc != base + 0x75D50:
        raise ValueError("expected the saved pre-constructor input")
    firmware = Path(case["plan"]["images"]["SPTM"]["path"]).read_bytes()
    if (_adr_target(firmware, 0x73684, 0), _adr_target(firmware, 0x75DF8, 1)) != (COPY_OFFSET, COPY_OFFSET):
        raise ValueError("firmware copy-address instructions changed")

    def anchor(offset):
        values = {row["PA"] for row in saved["translated_accesses"]
                  if row["mode"] == "r" and row["VA"] == base + offset}
        if len(values) != 1:
            raise ValueError(("missing ordinary region producer read", offset))
        return values.pop()

    with closing(LoaderBacking(case["plan"])) as memory:
        for row in saved["overlays"]:
            memory.write(row["address"], bytes.fromhex(row["data"]))
        count_pa, rows_pa = anchor(0xA5A58), anchor(0xA5A60)
        count, = struct.unpack("<I", memory.read(count_pa, 4))
        if not 0 < count <= 2048:
            raise ValueError(("region count", count))
        regions = tuple(struct.unpack("<QQI", memory.read(rows_pa + 24 * i, 20)) for i in range(count))

        def read(va, width):
            return memory.read(_physical(regions, va, width), width)

        image_count, = struct.unpack("<I", read(base + 0xA5410, 4))
        if not 0 < image_count <= 40:
            raise ValueError(("image count", image_count))
        images = {}
        for i in range(image_count):
            raw = read(base + 0xA5418 + 40 * i, 40)
            name = read(struct.unpack_from("<Q", raw)[0], 40).split(b"\0", 1)[0].decode("ascii")
            if name in images:
                raise ValueError("duplicate image descriptor")
            images[name] = struct.unpack_from("<QQI", raw, 16)
        _, ro_va, _ = images["SPTM-ro"]
        if ro_va - SPTM_RO_OFFSET != base:
            raise ValueError("published monitor image disagrees with retained relocation")
        copy_va, copy_pa = copy_location(ro_va, regions)
        source_pa, source_va, source_pages = images["BootArgs"]
        if source_pages != 1 or _physical(regions, source_va, COPY_BYTES) != source_pa:
            raise ValueError("BootArgs descriptor does not resolve")
        if _coverage(saved, copy_pa, COPY_BYTES) != COPY_BYTES or _coverage(saved, source_pa, COPY_BYTES) != COPY_BYTES:
            raise ValueError("pre-constructor source/copy has unwritten bytes")
        data = read_copy_source(memory.read, regions, ro_va)
        if data != memory.read(source_pa, COPY_BYTES):
            raise ValueError("saved ordinary source and copy differ")
        if struct.unpack_from("<HH", data) != (2, 0):
            raise ValueError("expected retained revision2/version0")
        trailer = bytes.fromhex(case["complete_source_input"]["trailer"])
        if data[PUBLIC_R2_BYTES:] != trailer:
            raise ValueError("explicit caller trailer changed")

    # Earlier normal memory-copy journals establish byte-write provenance.
    journal_path = copy_root / ("copy-target.json.gz" if actor == "target" else "C-v1/reference.json.gz")
    journal = _load(journal_path)
    if actor == "C":
        journal = journal["continuation"]["continuation"]
    written, stores, total = {}, 0, 0
    for mode, pc, address, width, encoded in journal["accesses"]:
        if mode != "w" or not copy_va <= address < address + width <= copy_va + COPY_BYTES:
            continue
        if pc - base not in (0x6BBDC, 0x6BBE8, 0x6BC08, 0x6BC10):
            raise ValueError("unexpected copy writer")
        payload = bytes.fromhex(encoded)
        if len(payload) != width:
            raise ValueError("short retired store")
        written.update((address - copy_va + i, value) for i, value in enumerate(payload))
        stores += 1
        total += width
    if set(written) != set(range(COPY_BYTES)) or any(data[k] != v for k, v in written.items()):
        raise ValueError("earlier actor-specific copy stores do not cover the saved copy")

    # Constructor is a later ordinary journal, not an exit-output dependency.
    later = _load(root / ("target.json.gz" if actor == "target" else "C-v1/C.json.gz"))
    overlap = sum(1 for op, _, a, n, _ in later["accesses"]
                  if op == "w" and a < copy_va + COPY_BYTES and copy_va < a + n)
    if overlap:
        raise ValueError("constructor modifies the BootArgs copy")
    summary = dict(actor=actor, input=str(root / suffix), copy_journal=str(journal_path),
                   input_pc_offset=0x75D50, monitor_base=hex(base), copy_va=hex(copy_va), copy_pa=hex(copy_pa),
                   public_source_va=hex(source_va), public_source_pa=hex(source_pa),
                   address_expression="SPTM-ro.VA - 0x4000 + 0x58258",
                   region_count=count, image_count=image_count, revision=2, version=0,
                   copy_bytes=COPY_BYTES, public_r2_bytes=PUBLIC_R2_BYTES,
                   explicit_software_trailer_bytes=len(trailer), AP_readable_prefix_bytes=0x480,
                   retired_copy_stores=stores, retired_store_bytes=total, unique_written_bytes=len(written),
                   pre_constructor_overlay_bytes=COPY_BYTES, ordinary_source_equal=True,
                   constructor_overlapping_stores=overlap, exit_outputs_read=False,
                   source_boundary="736-byte public r2 plus424-byte explicit software caller trailer",
                   address_boundary="BootArgs virtBase/physBase alone do not locate the monitor; SPTM-ro descriptor is required",
                   scheduling_boundary=case["constructor_after_entry_ABI"])
    return CopySource(actor, base, copy_va, copy_pa, source_va, source_pa, regions, data, summary)
