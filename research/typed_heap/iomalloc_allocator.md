# Actual IOMalloc allocator dependencies on the retained Bus

`iomalloc_allocator.c/.h` execute the actual allocator dependency prefixes at
`kalloc_ext@8026C54` and `zalloc_ext@8088EB0` (full VAs add
`FFFFFE0000000000`). The API uses the existing `mapper_bus` and actual callee
ABI. Public source shape is XNU `10063.141.1` `kalloc.c:2390` and
`zalloc.c:6834`; instruction order, offsets and flags follow the target 21G93
words. This is an allocator dependency implementation, not a completed heap.

## Direct component connection

```c
iomalloc_allocator_result allocator;
iomalloc_allocator_context context = {
    .bus = bus, .next = other_real_invoke, .opaque = other_context,
    .result = &allocator,
};
/* Pass iomalloc_allocator_invoke and &context to the existing
 * iomalloc_type_reference or driver_handshake_alloc_reference. */
```

`iomalloc_allocator_invoke` recognizes the two real targets, executes their C
control flow using the same Bus, and propagates exact stop/missing/width and
pending actual helpers. Other callees forward or strictly stop. Context totals
accumulate calls/reads/writes/actions; no successful allocation is supplied.
The existing typed/driver API and cached result layouts are unchanged.
`iomalloc_allocator_reference` is also callable with an actual allocator entry,
four original argument registers and original LR.

The normal-heap path reads `kh_type_hash@+14`, `kh_zstart@+16`, stats and heap
identity. The tagged-variable path reuses the existing
`ane_variable.c::ane_variable_consumer` rules: actual flags choose default,
typed-variable or data heap; stats, view start and heap start are read in target
order. CPU selection reads TPIDR through action8 and this Bus's thread/cpu
fields. Size-class arithmetic and zone-array addressing are target lowering;
no zone contents are constructed from that address calculation.

The actual zalloc prefix reads TPIDR at `8088ED4`, reads thread preemption at
`8088ED8`, writes its increment at `8088EE0`, then reads
`zone.z_pcpu_cache@+40` at `8088EE4`. Cache-zero reaches the actual tail call
`8089564`; nonzero cache traversal reads its local counters and may reach actual
refill helper `8089050`. The next unsupported free-element consumption is
`8088F04`. Large allocation remains the actual `8026E40` callee. An external
helper returning successfully stops at the exact post-call continuation; this
module does not turn it into a completed allocator result.

## New original execution and independent C

`Q/typed-iomalloc-allocator/checks.json` records
`PASS_IOMALLOC_ACTUAL_ALLOCATOR_DEPENDENCIES`: **3 new continuations / 35
original-word steps**, strict C compilation, ordered nonstack access, complete
nonstack RAM, architecture events, invoke propagation and aggregate-count
comparison all pass. Original results were saved before running C.

| Continuation | Actual boundary |
| --- | --- |
| Saved AP constructor → typed fallback `8026C54`, no added runtime inputs | `8026C78`, missing `KHEAP_DEFAULT.kh_type_hash@7A93B24`, 2B |
| Saved typed private-zone call → `8088EB0` | `8088ED8`, missing thread preemption at `6001A8`, 4B |
| Separate explicit thread-state function ABI, preemption initially 0 | Actual `8088EE0` writes 1, then `8088EE4` misses zone cache pointer at `400040`, 8B |

The first case restores the exact saved Frame and complete sparse RAM from
`ane-driver-handshake-typed/constructor-explicit-zero-zone-fallback-target.json.gz`.
It does not rerun the constructor, wrapper or external front end. The zone
cases likewise restore the exact saved actual callee from
`typed-iomalloc-type/wrapper-8004-private-target.json.gz`. Its TPIDR value comes
from that same parent's declared observation; no other Bus register bank or
RAM is imported.

The third case adds one explicitly labelled software preemption field as a new
function input. Its native missing-field sibling is retained. That case verifies
the real increment writer; it does not claim a native thread-initialization
producer. No zone/cache pointer, page inventory, heap header or returned
allocation was supplied. The existing zone/metadata producer code is reused as
algorithm/source evidence only, not as foreign successful RAM.

`source.json` binds the new windows; `inputs.json.gz` preserves exact parent
paths, sparse RAM, registers, original pending calls, architecture provenance
and the single additional input. Each `*-target.json.gz` preserves the new full
Frame and current stack; each `C/*-C-target.json.gz` precedes its comparison.
Branches after these strict boundaries are implemented only to the limits
stated above and were not exercised by the three saved inputs.

```text
python -B research/typed_heap/iomalloc_allocator.py
python -B research/typed_heap/iomalloc_allocator_check.py
```

Old 9-case typed, 4-case component, AVD and handshake inputs were not replayed.
Native heap/zone/percpu inventory production is still the next dependency;
the exact preemption and active allocator Frames remain in the saved targets.
