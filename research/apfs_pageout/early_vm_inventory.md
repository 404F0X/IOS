# Real early VM inventory

`vm_map_steal_memory` at `fffffe000873539c` contains the target compiler's
folded `zone_get_early_alloc_size` / `zone_early_mem_init`. It supplies three
static image pages, rather than asking the physical allocator for pages:
map objects `ac28000`, map entries `ac2c000`, hole objects `ac30000`, each
16KiB (all offsets use kernel base `fffffe0000000000`). The real producer
publishes the page/metadata ranges and calls `zba_init_chunk` to construct
the bitmap allocator over static `ac20000`. No freelist is an ABI input.

The retained VM Bus already contains zones15/16, so this experiment resumes
its own archived `vm_map_init` Frame at `87350ec`, after checking its saved
stack bytes are still present. It imports no ancestor RAM or PAC tokens.
The actual suffix creates zones17/18, then `zone_cram_early` and
`zcram_and_lock` zero and register the three image pages. Zones15/16/17
acquire 78/204/512 free objects, metadata and actual buddy-allocated bitmaps.
The target's stolen-page accounting subtracts three from the inherited zero
counters `ab5dbfc` / `ab81d94`, yielding `fffffffd`; enclosing physical boot
accounting remains an explicit unexecuted dependency.

Restoring the suspended `kmem_suballoc` Frame on this same Bus consumes the
produced inventory. Real zone allocation and its bit-scramble generator
choose map `fffffe000ac2afc0` and hole `fffffe000ac318a0`. The complete map
constructor initializes the map, hole ring, lock and references; the caller
adds its second reference. Remaining free counts15/17 are77/511. The held
physical page, zone16 expander/VMPRIV state and preemption3 remain retained.

`vm_map_enter` then evaluates the retained parent's actual finite bounds:
parent `17000`, min=max=0, pmap0, page shift14. The fixed request is
`fffffe1f19994000 + e6664000 = fffffe1fffff8000`. Its real range check
returns `KERN_INVALID_ADDRESS` (1), increments parent timestamp `+cc` to1,
releases the map lock, and disposes both empty local zap lists. The
`KMS_NOFAIL` caller reaches its actual panic entry `fffffe000872d078`;
the target panic body is the next execution boundary. The parent map's
bootstrap address range has not been produced in this component.

## Interfaces and explicit inputs

`early_vm_inventory_support.py` imports no VM checkpoint or architecture.
`function_abi`, `producer_static_storage`, `vm_map_fixup_fields`,
`target_words`, `target_cases` and `integration_order` expose function
entries, exact target words/cases and finite storage contracts for ANE's
own Bus/Frame/PAC. Both startup entries take no arguments: `873539c` then
`8735094`. Callers with already-created zones15/16 must resume their own
saved `87350ec` continuation. A fresh full initializer would correctly
panic on duplicate reserved zones. The recipient supplies its own image
BSS, finite stack, CPU/stat/zone defaults and authenticated image fixups.

The VM experiment uses an explicit64KiB stack at `3a0000` for the initial
producer. The later calls use their retained real stacks. Parent map17000,
thread/CPU/lock state and the original paused constructor are inherited
inputs, not outputs of physical VM bootstrap. Scope remains
`component-ABI-experiment`, caller `explicit884c8ABI`; actual boot still
requires TXM-rx loader property and76300 bit14 publication.

## New verification and retained outputs

Only the new365+5073+1069+296=6803 target instructions execute. Each segment
matches original machine words in complete Frame, persistent RAM, ordered
memory beats and definedness. Independent readable C matches persistent
RAM for all four segments (their scratch stacks are excluded). The final
reference also derives errno1 and the actual panic entry from the bounds
and nofail policy. Earlier250852-instruction zone/DRBG checks are inputs.

Output root is
`C:/Users/Color_Fox/apple-research-generated/20261210/apfs-early-vm-inventory`.
`checks.json` links the four compressed continuation checkpoints and the
single cumulative compressed `native-effects.jsonl.gz`. The terminal
checkpoint is `early-vm-map-enter-state.json.gz`. Build receipts bind
2428 newly added words (2634 words in the new function scope) to firmware.

The small `zone_va` correction preserves the accepted constructor fault
`pc=802dc30,error=1,detail=a` when a C-only reference/finalize restores a
Frame with cleared transient error fields. The existing checkpoint's
`stop` metadata was corrected directly from `constructor-check.json`.
