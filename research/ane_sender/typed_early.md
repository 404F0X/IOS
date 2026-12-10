# Typed startup: retained ancestor boundary

Status: **NEEDS_PRE_EXPANSION_CHECKPOINT**.

`typed_early.py` inspects only the own-ANE registry/permanent/seed lineage and
the existing recovery capsules. It does not construct a Bus, change a retained
Frame/RAM image, reverse writes, or run target instructions. The result is
`Q/ane-typed-early/ancestry.json`; `startup-entry-words.json` contains the
complete three target functions and their actual startup-record bindings.

Five complete seed checkpoints survive. The earliest is
`Q/ane-initializer-registry-seed/publisher-checkpoint.json`, PC `814f718`,
2,482,647 RAM bytes. It already contains `zone@ab61000 +20 = 7a7ca0`, whose
thread is `ac15d88`, equal to TPIDR_EL1. Every retained seed checkpoint has
this same suspended expansion. These are complete recoverable states after
the first permanent expansion began, not eligible pre-expansion sources.

The retained metadata traces the real component ancestry:

```
initializer-format/checkpoint
  registry/checkpoint              85c08ec (before AP thread-context read)
  registry-thread/checkpoint       85c0920 (SMR lookup, before pool creation)
  registry-pool/allocator-checkpoint 8085184 (before first ticket acquisition)
  registry-permanent/checkpoint    8701d54 (expander already published)
  registry-seed/publisher          814f718 (earliest complete survivor)
```

Each prefix above is `ane-initializer-`. The five earlier checkpoint paths
are absent from Q and from the recovery capsules. The metadata retains old
Frames, constructor arguments and declarations, but no corresponding earlier
RAM image. In particular `registry_permanent.paused_allocator_frame@8085184`
and `registry_thread.stages[*].final_frame` cannot be attached to seed RAM.

The target startup records establish the required order:

| Function | Complete target range | Actual function field | Subsystem/rank |
| --- | --- | --- | --- |
| zone_set_map_sizes | `87320c0..87321e0` (72 words) | `ac70c70` | KMEM 6 / FIRST 0 |
| zone_init | `8731ac0..8731cc8` (130 words) | `ac70cb8` | ZALLOC 7 / FIRST 0 |
| kalloc_init | `872d778..872d8d8` (88 words) | `ac6fe60` | ZALLOC 7 / THIRD 2 |

All three record arguments are NULL. `zone_init`'s submap loop and metadata
initializer precede its permanent-zone creation call at `8731b5c`; that call
block alone is not a replacement for the complete callback.

The shortest same-lineage rebuild anchor is the missing own-ANE
`ane-initializer-format/checkpoint.json`, the input to the existing registry
producer. Rebuild the AP CPU/thread dependency prelude before resuming its
registry/SMR/allocator consumer, then arrange the earlier KMEM/zone bootstrap
and ZALLOC callbacks in the recorded order. This requires a genuine own-Bus
initial image or original root constructor input; a surviving late checkpoint
plus an old Frame does not supply that image.

The immediate zone-layout dependencies are concrete. `zone_init@8731b14`
reads `zone_map_range.min_address@ac1be10`. Its direct writer is
`zone_set_map_sizes@87321b4`. The latter first reads
`PE_state.bootArgs@7ad5568` at `87320d8`, parses the actual `zsize` command-line
argument, and consumes the live memory-size operand at `ab9a148` on both
branches (`8732108/8732114`). The subsequent submap and metadata production
needs the same-domain VM/physical bootstrap state. No bucket count, physical
RAM extent, existing expander or lock is synthesized here.

Public source: `osfmk/kern/zalloc.c:10309` (zone_set_map_sizes), `10400`
(zone_init), `10493` (rank FIRST); `osfmk/kern/kalloc.c:2006` (rank THIRD).
The earlier 884-word scheduling diagnostic and all old behavior checks are
not executed by this locator. No new executable lifecycle checkpoint exists.
