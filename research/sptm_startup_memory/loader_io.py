"""Source-bound runtime-memory admission; never repair an incompatible DT.

PMAPIORanges and FourCC follow m1n1 1c6e5d8 adt.py:46 / utils.py:255.
The public XNU pmap_io_range_t calls these uint32 fields wimg/signature.
DRAM aperture bounds describe an address decoder, not installed RAM capacity.
"""
from dataclasses import dataclass
import struct

PIN = '1c6e5d8914628250709350418546f6bdc426f8cd'
B = 0xfffffff027000000
ROW = struct.Struct('<QQII')
HIGH_FLAGS = {31: 'STRONG_SYNC', 30: 'CARVEOUT', 29: 'NEEDS_HIBERNATING', 28: 'OWNED'}


@dataclass(frozen=True)
class IORange:
    address: int
    length: int
    flags: int
    signature: int

    @property
    def name(self):
        return self.signature.to_bytes(4, 'big').decode('latin-1')

    def describe(self):
        return dict(address=self.address, length=self.length, flags=self.flags,
                    name=self.name, pp_attr=self.flags & 0xffff,
                    wimg=self.flags & 0x3f,
                    named_flags=[name for bit, name in HIGH_FLAGS.items() if self.flags >> bit & 1])


def decode_ranges(blob):
    # This API requires complete records. m1n1 SafeGreedyRange itself accepts
    # a truncated final record; this stricter admission policy is intentional.
    if len(blob) % ROW.size:
        raise ValueError('incomplete 24-byte pmap-io-ranges record')
    return tuple(IORange(*row) for row in ROW.iter_unpack(blob))


def encode_ranges(rows):
    return b''.join(ROW.pack(r.address, r.length, r.flags, r.signature) for r in rows)


def target_rejection(rows, managed_base, managed_end):
    """Exact ordered 8a09c..8a0c4 gate, before any flags interpretation.

    End comparison deliberately includes equality, as actual CCMP/B.HS does.
    This function has no memory write or mechanism for discarding a row.
    """
    for index, row in enumerate(rows):
        reason = ('unaligned-address' if row.address & 0x3fff else
                  'unaligned-length' if row.length & 0x3fff else
                  'address-overflow' if row.address + row.length >= 1 << 64 else
                  'overlaps-managed-memory' if
                  row.address < managed_end and row.address + row.length >= managed_base else None)
        if reason:
            return dict(index=index, reason=reason, **row.describe())
    return None


class MissingRuntimeMemory(RuntimeError):
    def __init__(self, missing):
        self.missing = tuple(missing)
        super().__init__('NEED_RUNTIME_LOADER_MEMORY_ABI: ' + ', '.join(self.missing))


@dataclass(frozen=True)
class HostMemory:
    """Inputs from the *host m1n1* runtime, not the SPTM component BootArgs.

    heap_top is ProxyUtils.heap_top after heapblock_alloc/fallback and its heap
    reservations; carveouts are the complete mcc_get_carveouts list. Missing
    data never becomes zero or an empty carveout list.
    """
    phys_base: int | None = None
    mem_size: int | None = None
    mem_size_actual: int | None = None
    heap_top: int | None = None
    carveouts: tuple | None = None


def prepare_load(host):
    """Finite _prepare_load + unmap_carveouts arithmetic from pinned m1n1.

    Returns mapping descriptors without changing the caller's Bus/BootArgs.
    The required external runtime values retain their distinct source roles.
    """
    missing = [name for name in host.__dataclass_fields__ if getattr(host, name) is None]
    if missing:
        raise MissingRuntimeMemory(missing)
    phys_base = host.heap_top
    ram_base = phys_base & ~0xffffffff
    # HV.init:1441, _prepare_load:1766..1776. No template-derived RAM size.
    mem_top = host.phys_base + host.mem_size
    maps = [(ram_base, host.phys_base - ram_base, 'RAM-LOW'),
            (phys_base, host.mem_size_actual - phys_base + ram_base, 'RAM-HIGH')]
    if any(size < 0 for _, size, _ in maps) or mem_top < phys_base:
        raise ValueError('runtime host memory inputs produce negative m1n1 mapping size')
    for lo, size in host.carveouts:
        if lo <= 0 or size < 0:
            raise ValueError('carveout list must exclude the terminating base=0 entry')
        hi = lo + size
        trimmed = []
        for start, count, name in maps:
            end = start + count
            if hi <= start or lo >= end:
                trimmed.append((start, count, name))
            else:
                if start < lo:
                    trimmed.append((start, lo-start, name))
                if hi < end:
                    trimmed.append((hi, end-hi, name))
        maps = trimmed
    return dict(phys_base=phys_base, ram_base=ram_base, ram_size=host.mem_size_actual,
                guest_base=phys_base + (32 << 20), mem_size=mem_top-phys_base,
                mapping_descriptors=maps)


def boot_args_memory(prepared, *, adt_base, top_of_kernel_data):
    """_write_boot_args:1826..1830, before revision-specific serialization."""
    phys = prepared['phys_base']
    virt = 0xfffffe0010000000 + (phys & ((32 << 20)-1))
    return dict(mem_size=prepared['mem_size'], phys_base=phys, virt_base=virt,
                devtree=adt_base-phys+virt, top_of_kernel_data=top_of_kernel_data)


def admit(rows, managed_base, managed_end, dram_aperture):
    """Read-only admission of a candidate component ABI, without rebasing it."""
    lo, hi = dram_aperture
    return dict(accepted=target_rejection(rows, managed_base, managed_end) is None,
                target_rejection=target_rejection(rows, managed_base, managed_end),
                inside_mcc_dram_aperture=lo <= managed_base < managed_end <= hi,
                installed_ram_extent='requires runtime BootArgs; not encoded by aperture bounds')
