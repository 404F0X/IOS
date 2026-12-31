"""Compare the first IOMedia reader-writer access calculation to saved write gates."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from unicorn import (Uc, UC_ARCH_ARM64, UC_HOOK_MEM_READ, UC_MODE_ARM,
                     UC_PROT_EXEC, UC_PROT_READ)
from unicorn.arm64_const import (UC_ARM64_REG_PC, UC_ARM64_REG_W8, UC_ARM64_REG_W22,
                                 UC_ARM64_REG_W24, UC_ARM64_REG_W27, UC_ARM64_REG_X26)

from apfs_nx_media_result_reference_check import accesses, receipts, stage

HERE = Path(__file__).resolve().parent
LIVE = HERE.parents[3] / "sptm-boot-region-transition-live"
ARTIFACTS = HERE.parents[2] / "recovered-artifacts"
PUBLIC = ARTIFACTS / "sources/IOStorageFamily-e45fbe30"
KERNELS = {
    "21G93": ARTIFACTS / "firmware/build-21G93/kernel/kernelcache.release.ipad16.payload",
    "21G101": ARTIFACTS / "vm-vfs-upl/evidence/target/kernelcache.macho",
}
B = 0xfffffe0000000000
FOLD, FOLDED, MASK, PUBLISH, INITIAL, TABLE = (
    B + value for value in (0xa1582e8, 0xa158308, 0xa158420, 0xa158524,
                            0xa159c0c, 0x76ffd18)
)
ACCESS_LOAD, CALLBACK, PROVIDER, GENERATION, WRITE_RETURN = (
    B + value for value in (0xa158fec, 0xa160138, 0x86021c8, 0x86021e0, 0xa15911c)
)
MEMBER = "com.apple.iokit.IOStorageFamily"
TABLE_BYTES = 64


class Input(C.Structure):
    _fields_ = [(name, C.c_uint32) for name in ("request", "open_client_count",
                                                "previous_level", "writable", "active")]


class Candidate(C.Structure):
    _fields_ = [(name, C.c_uint32) for name in ("request", "row", "column", "table_value",
                                                "aggregate", "provider_level", "level_changed")]


def public_table():
    source = (PUBLIC / "IOMedia.cpp").read_text(encoding="utf-8")
    match = re.search(r"gIOMediaAccessTable\[8\]\[8\]\s*=\s*\{(.*?)\};", source, re.S)
    values = re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.S)
    table = bytes(int(word, 8) for word in re.findall(r"\b[0-7]{3}\b", values))
    assert len(table) == TABLE_BYTES
    header = (PUBLIC / "IOStorage.h").read_text(encoding="utf-8")
    for suffix, value in (("None", 0), ("ReaderWriter", 3), ("SharedLock", 4)):
        definition = re.search(rf"kIOStorageAccess{suffix}\s*=\s*(0x[0-9A-Fa-f]+)", header)
        assert int(definition.group(1), 16) == value
    return table


def firmware_image(path, KC, commands):
    kernel = KC(path)
    for command, pos, _ in commands(kernel.raw, kernel.members[MEMBER]["header"]):
        if command == 0x19:
            segment, base, _, file, size, _, prot = struct.unpack_from("<16sQQQQii", kernel.raw, pos + 8)
            if base <= TABLE and TABLE + TABLE_BYTES <= base + size:
                assert segment.rstrip(b"\0") == b"__TEXT" and prot == 1
                start = file + TABLE - base
                table = kernel.raw[start:start + TABLE_BYTES]
                break
    else:
        raise ValueError("missing IOMedia access table")

    words = {}
    for address in (*range(FOLD, FOLDED, 4), MASK, PUBLISH, INITIAL, ACCESS_LOAD):
        word, section = kernel.word(address)
        assert word and section["member"] == MEMBER
        words[address] = word
    return table, words


def native_fold(table, words, request):
    # The straight-line integer instructions work with the actual table VA.
    # Map only the aggregate block, mask instruction and read-only table.
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(FOLD & ~0xfff, 4096, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(TABLE & ~0xfff, 4096, UC_PROT_READ)
    cpu.mem_write(FOLD, b"".join(words[pc] for pc in range(FOLD, FOLDED, 4)))
    cpu.mem_write(MASK, words[MASK])
    cpu.mem_write(TABLE, table)
    reads = []

    def track_read(_cpu, _kind, address, size, _value, _context):
        reads.append((address, size))

    cpu.hook_add(UC_HOOK_MEM_READ, track_read)
    cpu.reg_write(UC_ARM64_REG_W22, request)
    cpu.reg_write(UC_ARM64_REG_W27, 0)
    cpu.reg_write(UC_ARM64_REG_X26, TABLE)
    cpu.emu_start(FOLD, FOLDED, count=(FOLDED - FOLD) // 4)
    assert cpu.reg_read(UC_ARM64_REG_PC) == FOLDED
    aggregate = cpu.reg_read(UC_ARM64_REG_W27)
    table_value = cpu.reg_read(UC_ARM64_REG_W8)
    cpu.emu_start(MASK, MASK + 4, count=1)
    assert cpu.reg_read(UC_ARM64_REG_PC) == MASK + 4
    (address, width), = reads
    assert width == 1
    return dict(aggregate=aggregate, provider_level=cpu.reg_read(UC_ARM64_REG_W24),
                table_address=hex(address), table_width=width, table_value=table_value,
                instructions=(FOLDED - FOLD) // 4 + 1)


def initial_state(folder, actor):
    source = stage(folder, "access", actor, ACCESS_LOAD)
    initialized = stage(folder, "initialized", actor, INITIAL + 4)
    media = source.case["registers"][22]
    writable = source.uint(media + 0x9d, 1)
    level = initialized.uint(media + 0xb0, 4)
    init_accesses = accesses(receipts(folder, "initialized", actor, INITIAL + 4))
    assert init_accesses == [("w", INITIAL, media + 0xb0, 4, level)]
    assert level == 0 and writable == 1
    return source, level, writable


def verify_write_gate(folder, actor, source, initial, candidate):
    x = source.case["registers"]
    completion, attributes, descriptor, media, offset = x[19:24]
    stored = media + 0xb0
    masked = stage(folder, "mask", actor, MASK + 4)
    published = stage(folder, "published", actor, PUBLISH + 4)
    provider = stage(folder, "provider", actor, PROVIDER)
    stalled = stage(folder, "generation", actor, GENERATION)
    rejected = stage(folder, "rejected", actor, CALLBACK)
    level = candidate["provider_level"]

    assert masked.case["registers"][24] == published.uint(stored, 4) == level
    publish_accesses = accesses(receipts(folder, "published", actor, PUBLISH + 4))
    assert publish_accesses == [("w", PUBLISH, stored, 4, level)]
    assert ("r", ACCESS_LOAD, stored, 4, level) in accesses(receipts(folder, "provider", actor, PROVIDER))
    assert ("r", ACCESS_LOAD, stored, 4, initial) in accesses(
        receipts(folder, "rejected", actor, CALLBACK))
    assert rejected.case["registers"][:4] == [source.uint(completion), 0, 0xe00002cd, 0]

    translated_offset = offset + source.uint(media + 0xa0)
    y = provider.case["registers"]
    assert y[0] == media and y[19:24] == [completion, attributes, descriptor, media, translated_offset]
    assert y[30] == WRITE_RETURN
    missing = [1, GENERATION, source.uint(media + 0x10) + 16, 4]
    generation_checks = json.loads((folder / "generation" / "checks.json").read_text(encoding="utf-8"))
    last = generation_checks["rows"][-1]
    assert int(last["stop"], 16) == GENERATION and last["strict"] == [missing]
    data = source.uint(descriptor + 0x78)
    payload_bytes = source.uint(descriptor + 0x50)
    original = source.read(data, payload_bytes)
    assert original == rejected.read(data, payload_bytes) == stalled.read(data, payload_bytes)

    return dict(initial_level=initial, conditional_published_level=level,
                recorded_mask_input=masked.case["registers"][27],
                write_provider_entry=hex(PROVIDER), write_provider_return=None,
                generation_stop=hex(GENERATION), missing_generation=hex(missing[2]),
                translated_offset=translated_offset, unchanged_payload_bytes=payload_bytes)


def check(root=LIVE, *, request=7, kernels=None):
    """Return the calculated level and the observed write projections."""
    if request not in (3, 7):
        raise ValueError("this reference accepts reader-writer requests 3 and 7")
    kernels = KERNELS if kernels is None else kernels
    if not kernels:
        raise ValueError("supply a retained firmware kernel image")
    sys.path.insert(0, str(HERE.parent / "recovery"))
    from rebind_21g93 import KC, commands

    documented_table = public_table()
    receipt = root / "apfs-nx-descriptor-binding" / "words.json.gz"
    with gzip.open(receipt, "rt", encoding="utf-8") as stream:
        bound_words = dict(json.load(stream))
    native = {}
    for name, path in kernels.items():
        firmware_table, words = firmware_image(path, KC, commands)
        assert firmware_table == documented_table
        for address in (MASK, PUBLISH, INITIAL, ACCESS_LOAD):
            assert words[address].hex() == bound_words[address]
        native[name] = native_fold(firmware_table, words, request)

    reports = {}
    with TemporaryDirectory(prefix="apfs-media-open-reference-") as tmp:
        library = Path(tmp) / "reference.so"
        subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-shared", "-fPIC", str(HERE / "apfs_nx_media_open_reference.c"),
                        "-o", str(library)], check=True)
        lib = C.CDLL(str(library))
        invoke = lib.apfs_nx_media_open_reference
        invoke.argtypes = [C.POINTER(Input), C.POINTER(C.c_uint8), C.POINTER(Candidate)]
        table_array = (C.c_uint8 * TABLE_BYTES).from_buffer_copy(firmware_table)
        for sample in ("vm", "8g"):
            folder = root / "apfs-nx-media-write" / sample
            reports[sample] = {}
            for actor in ("target", "C"):
                source, previous_level, writable = initial_state(folder, actor)
                scenario = Input(request, 0, previous_level, writable, 1)
                output = Candidate()
                assert invoke(C.byref(scenario), table_array, C.byref(output)) == 0
                candidate = {name: getattr(output, name) for name, _ in output._fields_}
                for observed in native.values():
                    for key in ("aggregate", "provider_level", "table_value"):
                        assert observed[key] == candidate[key]
                    expected_address = TABLE + candidate["row"] * 8 + candidate["column"]
                    assert observed["table_address"] == hex(expected_address)
                reports[sample][actor] = verify_write_gate(
                    folder, actor, source, previous_level, candidate)

    return dict(status="PASS_APFS_NX_MEDIA_OPEN_REFERENCE", request=request, candidate=candidate,
                native=native, reports=reports,
                request_source="explicit IOMedia handleOpen boundary condition",
                scenario=dict(active=True, writable=True, open_client_count=0),
                observed_open_request=None, provider_open_return=None, client_registration=None,
                actual_open_return=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=LIVE)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--request", choices=(3, 7), type=int, default=7)
    parser.add_argument("--kernel", type=Path, default=KERNELS["21G93"])
    parser.add_argument("--retained", type=Path, default=KERNELS["21G101"])
    args = parser.parse_args()
    report = check(args.input, request=args.request, kernels={"21G93": args.kernel, "21G101": args.retained})
    result = report["candidate"]
    print(report["status"], "request", result["request"], "aggregate", result["aggregate"],
          "provider_level", result["provider_level"], flush=True)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "compact.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
