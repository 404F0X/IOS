"""Check getProvider's ordinary fresh IOService cache against the saved missing read."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from unicorn import (Uc, UC_ARCH_ARM64, UC_HOOK_MEM_READ, UC_MODE_ARM,
                     UC_PROT_EXEC, UC_PROT_READ)
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_X0

from apfs_nx_media_open_reference_check import B, KERNELS, LIVE
from apfs_nx_recycle_reference_check import Snapshot

HERE = Path(__file__).resolve().parent
FRESH = HERE.parents[3] / "avd-registry-object"
SERVICE_BYTES = 0x88
EXPANSION_BYTES = 0x20
BODY, MISSING, CACHE_DONE, EXPANSION_WRITE, LOCK_WRITE = (
    B + offset for offset in (0x86021d8, 0x86021e0, 0x860224c, 0x85fb4d0, 0x85fb4dc)
)
BODY_BYTES = 0x20
SERVICE_FIELDS = ((0x10, 8), (0x30, 8), (0x38, 4))
Byte = C.c_uint8


class Identity(C.Structure):
    _fields_ = [("provider", C.c_uint64), ("registry_generation", C.c_uint32),
                ("provider_generation", C.c_uint32)]


def read(memory, address, size):
    return bytes(memory[address + i] for i in range(size))


def value(memory, address, size=8):
    return int.from_bytes(read(memory, address, size), "little")


def record(path):
    case = json.loads(path.read_text(encoding="utf-8"))
    memory = {cell["address"]: cell["value"] for cell in case["memory"]}
    return case, memory


def publication(case, pc, address, stored):
    assert dict(op="store", pc=pc, address=address, width=8, value=stored) in case["accesses"]
    return next(bytes.fromhex(row["bytes"]) for row in case["trace"] if row["pc"] == pc)


def initialized_subject(lib, folder):
    paths = {name: folder / (basename + ".json") for name, basename in (
        ("constructor", "receiver-ctor-0"),
        ("before", "native-registry-init-expansion-stop"),
        ("expansion", "actual-expansion-publication"),
        ("lock", "actual-lock-and-property-dict-publication-0"),
        ("ready", "actual-registry-dictionary-and-init-return-2"),
    )}
    constructor, zero_cache = record(paths["constructor"])
    before, entry = record(paths["before"])
    reserved, zero_expansion = record(paths["expansion"])
    locked, _ = record(paths["lock"])
    ready, final = record(paths["ready"])
    service = constructor["component_abi"]["address"]
    expansion = reserved["component_abi"]["address"]
    lock = locked["component_abi"]["lock"]

    assert constructor["component_abi"]["size"] == SERVICE_BYTES
    assert constructor["component_abi"]["provenance"] == "FRESH_ZERO_POSTALLOCATION_ABI"
    assert before["incoming_frame"]["x"][0] == service
    assert ready["stop"]["kind"] == "returned" and ready["frame"]["x"][0] == 1
    assert reserved["component_abi"]["size"] == EXPANSION_BYTES
    assert reserved["component_abi"]["provenance"] == "FRESH_ZERO_EXPANSION_ALLOCATION_ABI"
    assert all(expansion + i not in entry for i in range(EXPANSION_BYTES))
    assert read(zero_expansion, expansion, EXPANSION_BYTES) == bytes(EXPANSION_BYTES)
    for offset, width in SERVICE_FIELDS:
        assert value(zero_cache, service + offset, width) == value(entry, service + offset, width) == 0
    published = {
        EXPANSION_WRITE: publication(reserved, EXPANSION_WRITE, service + 0x10, expansion),
        LOCK_WRITE: publication(locked, LOCK_WRITE, expansion, lock),
    }
    registry = value(final, service + 0x18)
    assert registry == ready["component_abi"]["constructed_dictionary"]
    assert value(final, registry + 0x14, 4) == 0

    service_buffer = (Byte * SERVICE_BYTES).from_buffer_copy(read(entry, service, SERVICE_BYTES))
    expansion_buffer = (Byte * EXPANSION_BYTES)()
    assert lib.apfs_nx_provider_identity_init(service_buffer, expansion_buffer, expansion, lock) == 0
    identity = Identity()
    assert lib.apfs_nx_provider_identity_get(service_buffer, expansion_buffer, expansion,
                                             C.byref(identity)) == 0

    ready_service = read(final, service, SERVICE_BYTES)
    ready_expansion = read(final, expansion, EXPANSION_BYTES)
    assert ready_expansion == bytes(expansion_buffer)
    projected_service = bytearray(ready_service)
    for offset, width in SERVICE_FIELDS:
        field = slice(offset, offset + width)
        assert ready_service[field] == bytes(service_buffer[field])
        projected_service[field] = service_buffer[field]
    projected = (bytes(projected_service), bytes(expansion_buffer))
    observed = (ready_service, ready_expansion)
    inputs = {name: str(path) for name, path in paths.items()}
    return dict(service=service, expansion=expansion, registry=registry,
                identity={name: getattr(identity, name) for name, _ in identity._fields_},
                inputs=inputs), observed, projected, published


def firmware_body(path, published, KC):
    kernel = KC(path)
    for address, expected in published.items():
        word, section = kernel.word(address)
        assert word == expected and section["member"] == "com.apple.kernel"
    words = []
    for address in range(BODY, BODY + BODY_BYTES, 4):
        word, section = kernel.word(address)
        assert word and section["member"] == "com.apple.kernel"
        words.append(word)
    return b"".join(words)


def native_lookup(code, subject, blocks):
    service, expansion = subject["service"], subject["expansion"]
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(BODY & ~0xfff, 4096, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_write(BODY, code)
    for address, payload in zip((service, expansion), blocks):
        cpu.mem_map(address & ~0xfff, 4096, UC_PROT_READ)
        cpu.mem_write(address, payload)
    reads = []

    def record_read(uc, _kind, address, width, _value, _context):
        reads.append((uc.reg_read(UC_ARM64_REG_PC), address, width,
                      int.from_bytes(uc.mem_read(address, width), "little")))

    cpu.hook_add(UC_HOOK_MEM_READ, record_read)
    cpu.reg_write(UC_ARM64_REG_X0, service)
    cpu.emu_start(BODY, CACHE_DONE, count=BODY_BYTES // 4)
    assert cpu.reg_read(UC_ARM64_REG_PC) == CACHE_DONE
    identity = subject["identity"]
    assert cpu.reg_read(UC_ARM64_REG_X0) == identity["provider"]
    assert reads == [
        (BODY + 4, service + 0x10, 8, expansion),
        (MISSING, expansion + 0x10, 4, identity["registry_generation"]),
        (BODY + 12, service + 0x38, 4, identity["provider_generation"]),
        (BODY + 24, service + 0x30, 8, identity["provider"]),
    ]
    return dict(provider=cpu.reg_read(UC_ARM64_REG_X0), stop=hex(CACHE_DONE),
                reads=[dict(pc=hex(pc), address=hex(address), width=width, value=stored)
                       for pc, address, width, stored in reads])


def retained_missing(root):
    reports = {}
    for sample in ("vm", "8g"):
        folder = root / "apfs-nx-media-write" / sample
        reports[sample] = {}
        for actor in ("target", "C"):
            source = Snapshot(folder / f"generation-{actor}.json.gz")
            registry = source.case["registers"][8]
            address = registry + 0x10
            assert source.case["entry"] == MISSING
            assert source.uint(source.case["registers"][19] + 0x10) == registry
            assert not any(base < address + 4 and address < base + len(raw)
                           for base, raw in source.spans)
            receipts = sorted((folder / "generation").glob(f"slice-*/{actor}.json.gz"))
            with gzip.open(receipts[-1], "rt", encoding="utf-8") as stream:
                actual = json.load(stream)
            assert actual["strict"] == [[1, MISSING, address, 4]]
            reports[sample][actor] = dict(pc=hex(MISSING), address=hex(address), width=4, value=None)
    return reports


def check(root=LIVE, *, fresh=FRESH, kernels=None):
    kernels = KERNELS if kernels is None else kernels
    sys.path.insert(0, str(HERE.parent / "recovery"))
    from rebind_21g93 import KC

    with TemporaryDirectory(prefix="apfs-provider-identity-") as tmp:
        path = Path(tmp) / "reference.so"
        subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                        "-fPIC", "-shared", str(HERE / "apfs_nx_provider_identity_reference.c"),
                        "-o", str(path)], check=True)
        lib = C.CDLL(str(path))
        lib.apfs_nx_provider_identity_init.argtypes = [
            C.POINTER(Byte), C.POINTER(Byte), C.c_uint64, C.c_uint64
        ]
        lib.apfs_nx_provider_identity_get.argtypes = [
            C.POINTER(Byte), C.POINTER(Byte), C.c_uint64, C.POINTER(Identity)
        ]
        subject, observed, projected, published = initialized_subject(lib, fresh)

    native = {}
    for name, path in kernels.items():
        body = firmware_body(path, published, KC)
        native[name] = native_lookup(body, subject, observed)
        assert native_lookup(body, subject, projected) == native[name]
    return dict(status="PASS_APFS_NX_PROVIDER_IDENTITY_REFERENCE", fresh=subject, native=native,
                retained_missing=retained_missing(root),
                field="IORegistryEntry::ExpansionData::fRegistryEntryGenerationCount",
                initial_producer="IORegistryEntry::init, zeroed IOMallocType(ExpansionData)",
                updates=["IORegistryEntry::makeLink", "IORegistryEntry::breakLink"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=LIVE)
    parser.add_argument("--fresh", type=Path, default=FRESH)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = check(args.input, fresh=args.fresh)
    print(report["status"], report["fresh"]["identity"], flush=True)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "compact.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
