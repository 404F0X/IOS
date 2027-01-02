# Runtime DT I/O ranges and loader memory admission

The new read-only case is
`P/runs/sptm-loader-io-20261210T201958.110036Z/checks.json`.
It resumes the saved caller-prefix component state at `B+947d4` for inspection,
executes zero target instructions, and preserves its Frame, physical backing,
independent stack, and ordered memory-event count. The original 122762-word
integration remains the evidence for the actual diagnostic branch.

The incompatible input is the old explicit LAB managed interval
`0x800000000..0x800400000`. Original j717ap DT record **1** describes
`0x800000000 + 0x200000000`, signature **PCIe**, flags **0x27**. The same interval
appears in `/arm-io/ranges`. The original 88 records survive the existing
runtime DT production byte for byte. Removing a PCIe row is not a loader fix.

The ABI is `<uint64 address, uint64 length, uint32 flags, uint32 signature>`:
24 bytes, little endian. The signature integer is spelled as a big-endian
FourCC; physical bytes `65 49 43 50` mean `PCIe`. Flags/signature are separate
32-bit fields. `0x27` is `VM_WIMG_POSTED` in the public XNU ARM header
(`osfmk/arm/memory_types.h:41`), combining guarded, coherent, not-cacheable,
early-ack bits. Public `pmap_data.h:1895..1945` defines the 24-byte structure,
low 16-bit `pp_attr_t`, high mapping flags, and bits 31/30/29/28 as STRONG_SYNC,
CARVEOUT, NEEDS_HIBERNATING, OWNED. This record has none of those high flags.
The target's `8a09c..8a0c4` overlap gate precedes flags handling. In particular,
target `8a2b0` later reads the signature as W at +20, and `8a2d4` reads the
cache mode byte at +16. Reinterpreting flags cannot bypass the earlier check.

Original `/arm-io/mcc` says `dram-base=0x10000000000`,
`dram-limit=0x20000000000`: a DRAM **aperture**, distinct from this PCIe window.
`/memory/reg` is eight zero bytes. Aperture width is not installed RAM size;
neither it nor the BuildManifest supplies populated BootArgs RAM bounds.
The manifest identifies j717ap, iPad16,3, t8132, 21G101. The old LAB managed
bounds were produced by `887ec/887f8` from the old LAB BootArgs, not discovered
from this DT. The target rejection is therefore correct for those inputs.

## Executable source contract

The primary source is m1n1 commit
`1c6e5d8914628250709350418546f6bdc426f8cd`:

- `proxyclient/m1n1/adt.py:46..51`: PMAPIORanges parser/build structure.
- `proxyclient/m1n1/utils.py:255..275`: FourCC, SafeGreedyRange.
- `proxyclient/m1n1/hv/__init__.py:1425..1441`: live ADT, copy host BootArgs,
  and `mem_top = u.ba.phys_base + u.ba.mem_size`.
- Same file `1745..1756`: MCC carveout service; `1765..1776`: heap_top-derived
  guest physical base and host-memory mapping descriptors;
  `1823..1837`: guest BootArgs memory fields and revision-specific publication.
- `proxyclient/m1n1/proxyutils.py:54..86`: real BootArgs read, heapblock allocator
  or base/top-of-kernel-data fallback, optional M1N1HEAP override, reservations,
  then heap_top. These inputs belong to the host m1n1 runtime.

The pinned HV loader contains no pmap-io-ranges modification. The new check
executes the **exact extracted pinned ADT definitions** on all 88 actual
records and builds identical bytes. Independent readable C decodes both
32-bit lanes. The check then executes exact `_prepare_load` source with absent
native runtime context: its first statement stops on `u.heap_top`, completing
zero assignments. `HostMemory`/`prepare_load` expose the whole finite memory
arithmetic and carveout descriptor operation; `boot_args_memory` exposes its
subsequent BootArgs fields. Missing inputs raise `MissingRuntimeMemory`, never
default to zero/empty. These APIs do not mutate a Bus or publish TTBR state.

`decode_ranges` requires complete records as an explicit admission policy;
the pinned `SafeGreedyRange` parser itself accepts an incomplete trailing
record. The actual 2112-byte property has no trailing fragment. `admit.accepted`
reports the target I/O overlap/alignment gate; the aperture consistency result
is separate.

## Remaining entry boundary

Supply a sourced host BootArgs snapshot (`phys_base`, `mem_size`,
`mem_size_actual`), the actual m1n1 `heap_top` or its complete allocator inputs,
and the terminated hardware MCC carveout service result. A fresh explicitly
allocated LAB memory component may instead declare its inputs, with a separate
entry/checkpoint. The old diagnostic checkpoint stays at `B+947d4`; native
boot remains stopped at `890b0`, before the loader/TTBR block.

Run `loader_io_check.py --help` for source/checkpoint path arguments. Its
independent primary-source parser uses `construct==2.10.68`; the implementation
`loader_io.py` uses only the standard library. The tiny compiled C decoder and
checks receipt are the only new run outputs; no physical payload is copied.
