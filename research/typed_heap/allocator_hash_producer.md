# KHEAP_DEFAULT hash producer

Experiment hypothesis before execution: `7A93B24` is the actual dynamically
initialized `KHEAP_DEFAULT.kh_type_hash`, written by kheap_init_var rather
than a loader constant. Execute the true startup dispatch/prefix to its real
parent/permanent-allocation/entropy dependency; separately declare a new
post-early_random function ABI to execute the original hash computation and
view-list publication, then let the existing real allocator read that output
on this same component Bus. No hash constant, allocator success, zone start,
stats pointer, CPU bank or foreign RAM is supplied.

Expected: full startup stops on its parent kh_zstart or permanent allocator's
TPIDR_EL1. An empty early-random cache must call the original81383C4 and stop
without entropy. Existing cache consumption must shift/republish its real
input before selected-parent lookup. With an explicitly supplied post-return
X0 and range-count function ABI, the original872FAAC STRH produces the hash;
the real8026C54 must read it and stop at the next missing kh_zstart8026C7C.
Any contradictory ordered access/value rejects the corresponding C.

## Actual writer and startup order

- `KHEAP_DEFAULT` declaration is kalloc.c:210; KALLOC_HEAP_DEFINE in
  kalloc.h:181..187 emits STARTUP_ARG(ZALLOC,STARTUP_RANK_MIDDLE,...).
- Target original recordAC6FDC8: subsystem7, rank7FFFFFFF;
  authenticated callback fieldAC6FDD0 points872FACC and argumentAC6FDD8 points
  7A93B10. Existing startup_cursor source receipts supply the decoded format8
  facts; no materialized table or its Bus is imported.
- Actual `kheap_startup_init`872FACC..872FB98 reads heap ID+10.
  ID3 tail-branches872FB70→872F9C4 (full variable-heap constructor).
- `kalloc_init` recordAC6FE58 is same subsystem7/rank2, callback872D778.
  It precedes rankMIDDLE. Its already-confirmed zone/permanent lifecycle is
  reused as a dependency; its old execution is not repeated.
- `kheap_init_var`872F9C4..872FACC first copies KHEAP_KT_VAR fields from
  79D6998, then allocates32B permanent per-CPU stats through8085140. It
  increments zone_view_count79D6980, selects a flexible parent using actual
  kt_var_heaps79D1A20/kt_var_ptr_heaps79D1A24, cacheABE98E0 and early_random
  81383C4, writes selected parent kh_zstart at872FA80, then calls early_random
  again. `872FAAC STRH W8,[X19,#14]` is the exact hash writer.
- Hash range count79D6670 is `kmem_ptr_ranges` (vm_kern.c:664..669).
  Target masks the random low32 with3FFF for division, keeps direction8000,
  computes range+1, inserts its low8 bits, sets4000 and writes16 bits. Actual
  UDIV/32-bit wrapping is retained. Parent views are linked at872FAB0..FAB8.

Public implementation shape: XNU10063.141.1 kalloc.c:3208..3258 and
kalloc_hash_adjust:820..829. Native entropy, parent heap/zone inventory and
startup progress stay strict. Explicit post-return samples are software
function inputs, not device entropy or a successful native early_random run.

The target compiled heap-ID byte7A93B20 is3 (`__DATA_CONST`, fileA8FB20).
The declaration's raw zero hash is deliberately not used as live initialized
state: the actual randomizing872FAAC writer is required. The public macro's
prose says "last rank", while its emitted macro and this target record both
use rankMIDDLE=7FFFFFFF; the actual numeric record controls ordering here.

## New executable results and interface

`Q/typed-allocator-hash-producer/checks.json` records
`PASS_KHEAP_HASH_PRODUCER_AND_REAL_ALLOCATOR_READ`:7 new ABIs,164 original
words (including two newly connected real kalloc prefixes), independent C
complete nonstack RAM/ordered-access/return-or-fault comparison. Raw targets
are stored before C; `C/*-C-target.json.gz` precede assertions. No old case is
run. New inputs contain no Device transactions or successful allocation service.

| New input | Words | Result |
| --- | ---: | --- |
| Full startup callback, actual compiled heap ID3 |26|872F9E4 misses parent kh_zstart79D699E/2B |
| Full callback, explicit parent fields |49|three true heap field writes;8085170 misses TPIDR_EL1 |
| Explicit post-stats entry, empty entropy cache |8|actual81383C4 early_random strict invoke |
| Same entry, explicit own cache word |22|cache123456789ABCDEF0→12345678; selected parent79D7558 missing |
| Post-early_random entry, range count absent |3|872FA90 misses79D6670/4B |
| Explicit post-return random FEDCBA987654ABCD, range count3 |28|real STRH computesC003, real view links publish; kalloc reads it and misses7A93B26 |
| Explicit post-return random1234000000000000, range count7 |28|real STRH computes4001, same allocator next-field strict stop |

Use `allocator_hash_producer_reference(bus,entry,registers,caller_return,
invoke,opaque,&result)`. The result retains heap/selected_parent/hash,
pending actual call, counters and exact strict PC/address/width. Default NULL
invoke supplies no entropy or successful allocator result. Full entries need
X0=heap. The872FA24 interior needs X19=heap and a separately justified prior
per-CPU allocation lifecycle; the872FA88 interior needs X19=heap,
X20=selected-parent and X0=the explicitly sourced early_random return. Those
interiors leave omitted native startup work unresolved.

For the two connection checks, C first executes this producer on its input
Bus, then calls unchanged `iomalloc_allocator_reference` with a newly declared
normal kalloc function ABI on that same mutated Bus. Raw comparison separately
executes the same two function scopes with its own produced state; C never
uses target-final RAM. Both ordinary allocator reads at8026C78 consume the
newly calculated hash. The next read8026C7C strictly requires kh_zstart7A93B26;
no zone start, stats, thread or cache is supplied to make allocation succeed.

```text
python -B research/typed_heap/allocator_hash_producer_check.py --targets-only
python -B research/typed_heap/allocator_hash_producer_check.py
```

The original AP865E3B8/kernel_task Frame is unchanged. To run the full native
producer on its own AP Bus, its earlier ZALLOC work must produce parent zones
and permanent per-CPU stats, then its own early_random input and pointer-range
configuration must become available. This API preserves each actual boundary.
