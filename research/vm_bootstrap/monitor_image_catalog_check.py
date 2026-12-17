"""Offline C catalog of the saved AP consumer's published monitor images.

Reads existing target/C results only; no original execution or old check is
rerun. Compiles this diagnostic into a TemporaryDirectory, then compares both
actors with independent on-disk 21G101 Mach-O parsing and saved arm_vm offsets.
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
import ctypes as C
import gzip
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
AP = Path("pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/"
          "cpu-selection/arm-init/layout/debug")
ARGS = 0xFFFFFE00079D8E68
OFFSETS = (0xFFFFFE0007AD5220, 0xFFFFFE0007AD5248)
MASK = (1 << 64) - 1
IMAGE_FIELDS = ("header unslid_base unslid_top slide slid_base slid_top "
                "source_version commands command_bytes fields").split()
CATALOG_FIELDS = ("debug_header version count bootkc_header optional_debug "
                  "failed_address failed_width").split()


class Image(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in IMAGE_FIELDS] + [("uuid", C.c_ubyte * 16)]


class Catalog(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in CATALOG_FIELDS] + [("images", Image * 2)]


Read = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)


def load(path):
    with (gzip.open(path, "rt") if str(path).endswith(".gz") else path.open()) as stream:
        return json.load(stream)


class Sparse:
    def __init__(self, blocks):
        self.blocks = sorted((row["address"], bytes.fromhex(row["data"])) for row in blocks)
        self.starts = [a for a, _ in self.blocks]
        assert all(a + len(b) <= c for (a, b), (c, _) in zip(self.blocks, self.blocks[1:]))

    def read(self, address, width):
        chunks, end = [], address + width
        while address < end:
            index = bisect_right(self.starts, address) - 1
            if index < 0:
                raise KeyError((address, width))
            start, block = self.blocks[index]
            length = min(end - address, start + len(block) - address)
            if length <= 0:
                raise KeyError((address, width))
            chunks.append(block[address - start:address - start + length])
            address += length
        return b"".join(chunks)


def source_version(raw):
    return ".".join(str(value) for value in
                    (raw >> 40, (raw >> 30) & 1023, (raw >> 20) & 1023,
                     (raw >> 10) & 1023, raw & 1023))


def firmware_image(path):
    """Independent file parser; does not consume diagnostic C results."""
    data = path.read_bytes()
    magic, _, _, _, count, size, _, _ = struct.unpack_from("<8I", data)
    assert magic == 0xFEEDFACF
    end = 32 + size
    assert end <= len(data)
    cursor, base, top, identity, version = 32, None, 0, None, None
    for _ in range(count):
        kind, width = struct.unpack_from("<II", data, cursor)
        assert width >= 8 and cursor + width <= end
        raw = data[cursor:cursor + width]
        if kind == 0x19:
            address, length = struct.unpack_from("<QQ", raw, 24)
            top = max(top, address + length)
            if raw[8:24].rstrip(b"\0") == b"__TEXT":
                assert base is None
                base = address
        elif kind == 0x1B:
            assert identity is None
            identity = str(uuid.UUID(bytes=raw[8:24]))
        elif kind == 0x2A:
            assert version is None
            version = struct.unpack_from("<Q", raw, 8)[0]
        cursor += width
    assert cursor == end and base is not None and identity is not None and version is not None
    return dict(unslid_base=base, unslid_top=top, uuid=identity,
                source_version=version, source_version_text=source_version(version),
                commands=count, command_bytes=size, fields=3), data[:end]


def invoke(fn, sparse, *, deny=None, patches=(), source=ARGS):
    accesses, errors = [], []

    @Read
    def read(_, address, target, width):
        try:
            if deny is not None and address <= deny < address + width:
                raise KeyError((deny, 1))
            raw = bytearray(sparse.read(address, width))
            for start, replacement in patches:
                left, right = max(address, start), min(address + width, start + len(replacement))
                if left < right:
                    raw[left - address:right - address] = replacement[left - start:right - start]
            C.memmove(target, bytes(raw), width)
            accesses.append(dict(address=hex(address), bytes=width, status="read"))
            return 1
        except KeyError:
            accesses.append(dict(address=hex(address), bytes=width, status="missing"))
            return 0
        except Exception as error:
            errors.append(repr(error))
            return 0

    out = Catalog()
    status = fn(read, None, source, C.byref(out))
    assert not errors, errors
    return status, out, accesses


def image_dict(image):
    return dict(**{name: getattr(image, name) for name in IMAGE_FIELDS},
                uuid=str(uuid.UUID(bytes=bytes(image.uuid))),
                source_version_text=source_version(image.source_version))


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--q", type=Path, default=(REPO / "../..").resolve())
    parser.add_argument("--firmware", type=Path, default=REPO.parent / "recovered-artifacts/firmware")
    args = parser.parse_args()
    root = args.q / AP
    out = args.q / "sptm-boot-region-transition-live/monitor-image-catalog"
    out.mkdir(parents=True, exist_ok=True)
    manifest_path = args.firmware / "restore-21G101.json"
    manifest = load(manifest_path)
    assert manifest["build"] == "21G101"
    firmware = {}
    for label, name in (("SPTM", "sptm.t8132.release.im4p.payload"),
                        ("TXM", "txm.iphoneos.release.im4p.payload")):
        metadata, header = firmware_image(args.firmware / name)
        assert manifest["restored"][label.lower()]["uuid"] == [metadata["uuid"]]
        firmware[label] = (metadata, header, str(args.firmware / name))
    receipts = load(root / "projection-source.json")
    saved_checks = load(root / "C-v1/checks.json")
    reports, negative = [], []
    with tempfile.TemporaryDirectory(prefix="monitor-image-catalog-") as temporary:
        library = Path(temporary) / "catalog.so"
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                   str(HERE / "monitor_image_catalog.c"), "-o", str(library)]
        build = subprocess.run(command, capture_output=True, text=True)
        (out / "build.log").write_text(" ".join(command) + "\n" + build.stdout + build.stderr)
        assert build.returncode == 0, build.stderr
        lib = C.CDLL(str(library))
        fn = lib.vm_monitor_image_catalog
        fn.argtypes = [Read, C.c_void_p, C.c_uint64, C.POINTER(Catalog)]
        fn.restype = C.c_int
        for actor, relative, receipt in zip(
                ("target", "C"), ("images/step-target.json.gz", "images/C-v1/step-C.json.gz"),
                receipts["actors"], strict=True):
            assert receipt["actor"] == actor
            path = root / relative
            saved = load(path)
            sparse = Sparse(saved["blocks"])
            # Bind to the producer receipt already admitted by the original AP
            # continuation. This compares existing bytes; it adds no projection.
            for block in receipt["projected_blocks"]:
                raw = bytes.fromhex(block["data"])
                assert sparse.read(block["address"], len(raw)) == raw
            status, catalog, accesses = invoke(fn, sparse)
            assert status == 0, (actor, status, catalog.failed_address, catalog.failed_width)
            assert catalog.debug_header == receipt["debug_header"]
            assert catalog.bootkc_header == receipt["kernel_header"]
            assert (catalog.version, catalog.count, catalog.optional_debug) == (2, 3, 0)
            images = {}
            for index, (label, storage) in enumerate(zip(("SPTM", "TXM"), OFFSETS, strict=True)):
                image = image_dict(catalog.images[index])
                expected, header, source = firmware[label]
                for key, value in expected.items():
                    assert image[key] == value, (actor, label, key, image[key], value)
                assert sparse.read(image["header"], len(header)) == header
                expected_slide = (image["header"] - expected["unslid_base"]) & MASK
                assert image["slide"] == expected_slide
                assert image["slid_top"] == (expected["unslid_top"] + expected_slide) & MASK
                bounds = struct.unpack("<5Q", sparse.read(storage, 40))
                assert bounds == tuple(image[key] for key in
                                       ("unslid_base", "unslid_top", "slid_base", "slid_top", "slide"))
                for key, value in saved_checks["images"][label].items():
                    assert image[key] == int(value, 16)
                images[label] = dict(image, firmware_source=source, header_bytes_equal=True,
                                     saved_AP_arm_vm_outputs_equal=True,
                                     address_fields={key: hex(image[key]) for key in
                                                     ("header", "unslid_base", "unslid_top",
                                                      "slide", "slid_base", "slid_top")})
            reports.append(dict(actor=actor, source=str(path),
                                debug_header=hex(catalog.debug_header),
                                bootkc_header=hex(catalog.bootkc_header),
                                debug_version=catalog.version, image_count=catalog.count,
                                optional_debug=catalog.optional_debug, images=images,
                                publisher_source=receipt["source"],
                                publisher_scope=receipt["publisher_scope"],
                                existing_projection_receipt=str(root / "projection-source.json"),
                                read_accesses=accesses))
            if actor == "C":
                # Only private callback views change: existing actor RAM and
                # firmware files remain byte-identical.
                cases = [
                    ("missing_Args_link", dict(deny=ARGS + 0x60), 1),
                    ("missing_TXM_header", dict(deny=catalog.images[1].header), 1),
                    ("bad_DEBG_version", dict(patches=[(catalog.debug_header + 4, struct.pack("<I", 3))]), 2),
                    ("zero_command_width", dict(patches=[(catalog.images[0].header + 36, bytes(4))]), 3),
                ]
                for name, options, expected_status in cases:
                    code, failed, reads = invoke(fn, sparse, **options)
                    assert code == expected_status, (name, code)
                    negative.append(dict(case=name, status=code,
                                         failed_address=hex(failed.failed_address),
                                         failed_width=failed.failed_width, reads=len(reads)))
    assert reports[0]["images"] == reports[1]["images"]
    report = dict(status="PASS_MONITOR_IMAGE_CATALOG", restore_build=manifest["build"],
                  restore_manifest=str(manifest_path), actor_results=reports,
                  saved_AP_checks=str(root / "C-v1/checks.json"),
                  original_execution_rerun=False, existing_bytes_modified=False,
                  firmware_header_fallback_used=False,
                  scope="offline read-only diagnostics of existing AP sparse-VA projection",
                  limitations=["Native AP mappings and the continuous guarded SPTM constructor remain pending.",
                               "BootKC header pointer is retained; this catalog identifies only SPTM and TXM.",
                               "21G101 is restore provenance; displayed component versions are LC_SOURCE_VERSION."],
                  negative_read_views=negative)
    write(out / "catalog.json", report)
    checks = dict(status=report["status"], actors=2, images_per_actor=2,
                  firmware_header_bytes_equal=True, UUID_source_version_bounds_equal=True,
                  saved_AP_arm_vm_outputs_equal=True, diagnostic_negative_cases=len(negative),
                  original_execution_rerun=False, result=str(out / "catalog.json"))
    write(out / "checks.json", checks)
    print(json.dumps(checks))


if __name__ == "__main__":
    main()
