# Early map inventory, ordered ancestor

Hypothesis before execution: the target PMAP_STEAL callback produces the map,
entry and hole storage before `vm_map_init`; cramming must run there instead
of inserting stock into the paused `zone_expand_locked` consumer. Inspect the
target producer before assuming the public source's word “stolen” entails a
new pmap allocation. A real unknown CPU/memory input remains a strict boundary.

New branch input: the preserved pre-zone/pre-expander same-Bus ancestor,
explicit target C first-use `__BOOTDATA,__init` declarations, and write-only
destinations actually overwritten by the producer. The old cached constructor
is reusable only after every ordered read matches the changed ancestor. Its
original stack stays live; cramming has a separate component call stack.
No successful allocator result, map, free element or CPU cache geometry is input.

The target `vm_map_steal_memory=[873539C,8735454)` folds all three sizes to
`4000`. It initializes `zone_info` and the buddy allocator, then publishes
`map_data/kentry_data/holes_data`. `zone_early_mem_init=[8731958,87319C8)`
contains the same inlined setup. Actual pages are static storage at `AC28000`,
not a newly supplied physical allocation. Public correspondence:
`vm_map.c:1273..1323`, `zalloc.c:1906..1926,4078..4095,10510..10546`.

`source.json` binds the existing decoded format8 startup record at `AC711F0`:
subsystem `PMAP_STEAL=5`, rank `FIRST=0`, callback `873539C`. The callback
is placed before the already retained phase-completion writer and map constructor.
This ordered component uses the original explicit phase-writer ABI, with full
native startup callbacks and BootArgs still absent.

## Executed result

`Q/vm-early-map-inventory/checks.json` records
`PASS_EARLY_MAP_INVENTORY_AND_STRICT_CRAM`, **395 new retired words**:

| New scope | Words | Nonprivate reads/writes | Compared RAM | Result |
|---|---:|---:|---:|---|
| Complete actual `vm_map_steal_memory` |365|24/40|125,786 B|Returns to the explicit caller `110000`|
| Actual `zone_cram_early` on the produced map range |30|0/8|176,098 B|`7FC0C48`, unknown `DC ZVA X3` (`D50B7423`)|

The actual producer writes all three sizes `4000`; pointers are
`AC28000`, `AC2C000`, `AC30000`. `zone_info` contains early range
`[AC28000,AC34000)`, metadata base computed as
`AC1BE20 - uint32(AC28000 >> 14)*16`, and bitmap range `[AC20000,AC24000)`.
The real buddy algorithm initializes split bits and all usable free-chain heads
from the declared cold bytes. It performs no allocation-return service.

`ordered-constructor-read-proof.json` checks every read of the cached phase/
constructor prefixes against this producer's changed Bus and applies their
already executed writes in order. No original constructor instruction is
executed again. The map descriptor's real self/stats remain produced by that
constructor. The still-paused ID16 constructor frame and its original stack
stay live. `zone_cram_early` uses a distinct stack at `8B00000+2000`, with
arguments from the actual `873512C..8735148` map-data/size/zone reads, exposed
as a separate function ABI while the outer constructor remains paused.

Eight actual bzero stores clear the first64 bytes. The next instruction is
`7FC0C48 DC ZVA X3`, with `X3=AC28040`; current-Bus zero-block geometry and
permission are unknown. The oracle stops before executing Unicorn's implicit
CPU defaults. No free element or crammed metadata has been published.
This target producer does not call `pmap_steal_memory`; static startup pages
and their later relocation must be distinguished from a physical-page supply.

The C API is `vm_early_map_inventory_reference` in `early_map_inventory.h`.
It executes the complete producer or the actual first early-cram prefix using
PC-aware read/write callbacks. Unknown small bzero/callee paths stay strict;
void-method `value` is not an ABI return. Producer outputs are the named
map/entry/hole fields. `early_map_inventory_check.restore_checkpoint(directory)`
returns `(saved, cells, frame, architecture)` without guest replay. The full
checkpoint preserves the strict ZVA Frame, all RAM, constructor/caller Frames,
and both live stacks. Native phase/BootArgs and the older held-expander Frame
remain in their existing artifacts.

Command (WSL researcher venv, repository cwd):
`python -B research/vm_bootstrap/early_map_inventory_check.py`.
Targets were saved before C. Complete ordered nonprivate accesses, RAM and
architecture/Device state match; old passed scopes executed0 times.
