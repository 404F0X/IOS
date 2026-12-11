# Runtime heap → command backing → retained NID consumer

The target now creates the runtime heap, registers a real 512 KiB region,
allocates the retained command backing, publishes it at object `+0x1ff8`,
and resumes the original NID consumer. Output is
`Q/ane-runtime-heap-function/checkpoint.json`; its final Frame stops at
`0x76f54`, a one-byte read of queue state `0x75000183`.

## Inputs and execution

This continues `Q/ane-patchbay-guard/checkpoint.json`, the explicit
synthetic-entropy guard branch. The separate function ABI provides:

- A first-use unowned mutex at `0x50ac70` and absent runtime-heap pointer at
  `0x50ae20`; heap metadata itself is absent until target stores produce it.
- The target file-backed zero bytes at `0xd8900..0xd9900`, admitted as the
  cold static heap region for this function invocation.
- Caller software address `0x78000000`, total size `0x180000`, and a separate
  producer stack. Only the first `0x80000` bytes of the software region are
  admitted, filled with `cc` rather than prepared allocator metadata.

Actual `0x93db8` checks the caller size. The target writer `0x93df4` selects
`0x80000`, and `0x93df8` calls `0x9f2ac`. That calls first-use `0x9f300`,
which initializes heap metadata, publishes `0x50ad40` through `0x50ae20`,
and registers its static region. The outer `0x9f2ac` then registers the new
software region through `0x99f98`. All region records, free headers, links,
totals and lock transitions come from target instructions.

The producer Frame is saved at `0x93dfc`. Its remaining boot helper tail
creates another heap; that tail remains pending. This permits the retained
7096-byte method heap and its contents to remain intact. The software region
address and cold component lifecycle are explicit ABI inputs; native boot
memory ownership and the complete boot helper lifecycle remain unresolved.

The retained allocator resumes at its original `0x9f328`. Real `0x9f688`
allocates a `45704`-byte block for the `45695`-byte request and zeroes the
payload through the target memory routine. The actual result is
`0x78074d60`. Real `0x6e990` publishes that result; the retained `0x76f20`
consumer derives and stores command pointer `0x78075000` for NID 1 at
descriptor `+0x10`.

## Checks and saved stages

`runtime_heap_boot.c` independently computes region metadata, alignment,
high-end split layout, allocation header and NID command address.
`checks.json` records **3898 new original instructions PASS**:

| Saved stage | Instructions | Final PC |
| --- | ---: | --- |
| Runtime registration prefix | 358 | `0xa5028` |
| Shared epilogue and registration completion | 385 | `0x93dfc` |
| Original fallback and payload clearing | 3118 | `0xa50a0` |
| Allocator epilogue and backing publication | 5 | `0x6e998` |
| Original NID consumer | 32 | `0x76f54` |

Each stage preserves its target result before the original-word comparison,
then saves PASS before continuation. Previously passed stage inputs are
restored on resumption. Full GPR/SIMD/SP/PC/NZCV, complete own RAM and ordered
write bytes match the Unicorn oracle. The newly bound map has 563 target
words and no unsupported words.

The existing software PAC architecture is reused. The explicit DC ZVA
granule is 64 bytes. Unicorn reports a write hook for failed CAS; the oracle
executes the exact `0x9baf8` serial CAS semantics with a conditional store,
so an unsuccessful comparison contributes no architectural write. This is
recorded in the Python oracle rather than treating the extra UC event as a
target store. The target CAS implementation and its output remain intact.

The source receipt is `source.json`; full snapshots, raw-word maps, stage
accesses and independent C library are in the same output directory. The
strict native guard checkpoint and the earlier 126/8, 128 and 2954 inputs
are ancestors, not repeated executions.

## Remaining dependency

Current Frame is `PC=0x76f54`, strict read `0x75000183`, width 1. This is
manager queue state selected by the retained queue index. Its producer is
the next dependency. The original slot Frame and the producer tail Frame
remain in checkpoint metadata. Native entropy, native runtime-region
ownership and the rest of boot registration retain their earlier boundaries.
