# Returned early_random → zone VA → real submap constructor

`zone_va.py` resumes the accepted `lab-early-random-return-state.json` at
`fffffe000808571c`; it does not replay seed production. All addresses below are
offsets from `K=fffffe0000000000` unless written in full.

The real `zone_expand_locked` body (`808534c..808657c`) consumes the returned
random word and runs four further actual HMAC-DRBG generations. For zone16 it
selects **14 runs, 14 pages, 4 guard pages, mask 0x2421, no leading guard,
0x48000 bytes**. The accepted DRBG counter advances 2→6. The next actual load
at `80859e0` reads zero from `zone_submaps[0]=K+79d3b40`; the real mutex lock
reaches `802dc30`, whose 16-bit read at address **0xa** fails. The original
allocation Frame remains archived in `zone-va-selected-state.json` and the
actual fault in `zone-va-missing-submap-state.json`.

## Actual producers, with a separate explicit initializer ABI

The experiment invokes the real `zone_set_map_sizes@87320c0` and then
`zone_init@8731ac0` using a declared zeroed 64-KiB LAB stack at `390000`,
SP=`39f000`, and the component return address `90000`. This is a separate
initializer invocation; enclosing kmem startup and its VA reservation/
assignment have not executed. The finite stack provides storage, not a map,
allocator return, or free page.

The existing command line has no `zsize` override. The real `physmem` global
`K+ab9a148` is zero in the retained component state; it remains zero. Actual
firmware ratios `[15,5,15,15,15,15,20]` total100 and describe 24GiB of zone VA.
`zone_set_map_sizes` executes its real publishers:

| Field | Target write | Produced value |
|---|---|---|
| maximum zone physical pages | `8732160` → `79d3b80` | 0 |
| zone-map minimum hint | `87321b4` → `ac1be10` | `fffffe1f19994000` |
| metadata reservation size | `87321c0` → `ac1bdf8` | `1820000` |
| bits reservation size | `87321d0` → `ac1be00` | 0 |

The minimum is the startup packing/reservation hint, not a completed kmem VA
reservation. The real `zone_submap_init@87321e0` verifies its range through
`vm_packing_pointer_range_valid@80cbf60`, chooses size`e6664000`, increments
`early_map_owner_count@ac68db8` 0→1, and stores owner address`K+79d3b40` into
`early_map_owners@ac68dc0` at `8732304`. The map pointer itself is still zero.

The actual call at `8732328` enters `kmem_suballoc@80c8e84`, parent map`17000`,
size`e6664000`, create-options8, VM flags`4000`, KMS flags`100001`, tag`c`.
The retained parent pmap is null. Actual `vm_map_create_options@80d4ed8` asks
zone15 for a map via `zalloc_ext@8088eb0`; its empty free inventory triggers
the real zone expansion protocol. It publishes another live expander context
at`39ecd0` into zone15+20, acquires/releases its real ticket lock, and balances
preemption3→4→3. Two further genuine DRBG generations advance counter6→8 and
select **3 runs/pages, 2 guards, mask4, one leading guard, 0x14000 bytes**.
The real zero submap lock read again stops at`802dc30`, address`0xa`, width2.

The next actual resource is the early VM map inventory. Public
XNU10063.141.1`vm_map.c:1272` reserves maps/entries/holes through
`vm_map_steal_memory` → `zone_early_mem_init` before dynamic zone expansion can
create submaps. No such inventory is supplied in this component.

## Preservation and validation

The original zone16 expander`28fc60`, VMPRIV bit, preemption3, held descriptor
`K+320000`/PA`8001b4000`, free_count0, original wakeup/page-wait/fault archives,
and scope`component-ABI-experiment` are preserved. The original boot still
has unmet TXM-rx loader property and76300 bit14 publication, flags`17b`.

The new build retains accepted seed/VM words and adds1619 target words;
1868 words lie in newly covered function bodies. The new FMOV D,X, CNT.8B
and UADDLV H,.8B native semantics implement their architectural zeroing.
An unexecuted later `zone_init` LDUMAX at8731c1c remains a strict unsupported
word; the current resource boundary occurs earlier.

Five new raw/native segments execute **250852 instructions** (166681+13+
430+147+83581), with full general/SIMD Frame, RAM/overlay and ordered read/
write effects equal. Independent readable C uses the accepted K/V and actual
HMAC-DRBG algorithm, models guard geometry and the real startup/zone protocols,
and matches all persistent memory plus the new expander context. It provides
no successful target service result.

Generated output root (moved off the full F: drive):
`C:\Users\Color_Fox\apple-research-generated\20261210\apfs-zone-va`.
`checks.json` holds the five results. Final checkpoint:
`zone-va-map-constructor-boundary-state.json`; its `paused_zone_va_frame`
retains the suspended zone16 caller. Raw source/word evidence is in
`source-receipt.json`, `target.asm`, and each segment's ordered-effects files.

Build with `zone_va_build.py --artifact-root P --run-root OUT`; check phases
with `ZONE_VA_CASE=select`, `missing-submap`, `sizes`, `register`, `constructor`,
`constructor-reference`, `finalize` and `zone_va_check.py` using the same
arguments. The last two phases consume accepted target checkpoints and run
only independent C; accepted seed/retype/VM checks are not invoked.
