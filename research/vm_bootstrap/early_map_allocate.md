# Real crammed map-zone allocation

Hypothesis before execution: the actual crammed map zone supplies an element
by consuming its own bitmap and metadata, permitting real map initialization
without an allocator-return service. Run the actual map-create function ABI
`(pmapNULL,min0,max100000,options8)` on the same earlier Bus; give it a new
private stack and preserve the incomplete ID16 constructor Frame/live stack.
Native BootArgs/pmap and unknown inventory remain strict. The previous held
expander Bus is not an input. Targets are saved before C.

## Result: six new scopes,354 original words

`Q/vm-early-map-allocate/checks.json` aggregates six PASS comparisons:

|Scope|Words|Nonprivate reads/writes, normalized to8B|Result|
|---|---:|---:|---|
|Actual map-create on crammed Bus|77|12/2|80895FC needs zone_caching_disabled@AB2E278/1B|
|Exact cold C declaration -1, actual scramble caller|44|1/0|8138DA8 needs random cache ABE44C0/4B|
|Explicit post-randomizer ABI8089604|87|15/5|Consumes bit1;8089888 needs logging flag ABE46F8/1B|
|Actual logging-declaration/read, unlock, zero check|86|37/2|Returns calculated AC28170 to original80D4F14|
|Actual map initialization, holes allocation|53|7/16|8088EE4 reads NULL+40, ID17 self still0|
|Earlier real random_bool_init producer|7|0/0|8138C50 needs prng_ready@79D83E8/4B|

Native allocation remains at its true PRNG cache/seed dependency. The interior
ABI is separate: it begins at8089604 using the actual live uncached/map caller
stack and current metadata/list inputs, supplies no randomizer return, seed,
element or future RAM. It declares32B target zone_stats_startup cold C storage,
including round-robin0. It never claims the full native PRNG prefix completed.

Real `zone_meta_find_and_clear_bit@8089BB4` consumes bit1 of bitmap AC201C0,
writes round-robin1, changes metadata allocated-size1→209, and free78→77
while avail stays78. Current page AC28000 + actual zone offset160 + bit1*208
produces **AC28170**; actual stats accounting adds208. The next scope admits
the target's zero C logging declaration, performs real ticket unlock and
`bcmp_zero@7FC6720`, then returns that calculated pointer to the real map caller.
Preemption returns to0. No allocator-return service supplies this address.

Original map code initializes self links, min0/max100000, pmapNULL,
page-shift14, reference1, size limits and option fields in that actual208B
element. Its next holes-zone allocation reads this Bus's ID17 self/stats0
because the retained ID16 constructor remains incomplete. The real zalloc
prefix increments preemption to1 and stops reading address40/8B. The original
constructor Frame/live stack and original caller remain in the checkpoint.

The true earlier seed writer is `zone_bootstrap:8731784→
random_bool_init=[8138C34,8138D14)`, matching zalloc.c:9947 and
prng_random.c:367..419. Its read-frandom path tests prng_ready@79D83E8 and
uses authenticated generator/early-DRBG callbacks to write the16B seed.
The new earlier-ancestor seed ABI reaches that first missing read. It receives
no zero seed or cached random bits; the later ID16 Frame is a parent artifact,
not a live frame produced in this earlier branch.

## API and artifacts

`vm_early_map_allocate_reference` directly links
`typed_heap/iomalloc_allocator.c` for the real zalloc_ext prefix. New uncached
code computes bitmap selection, metadata/count consumption, stats, unlock and
zero-check using the same Bus. The shared prefix's documented post-callee
boundary advances only after this real C callee returns its calculated value.
Unknown flags, list migrations, alternate PRNG/allocator paths remain strict.

Inputs/targets/checkpoints are scope-named. `native/cache/bit/return/map/seed-
checks.json` retain each comparison; aggregate `checks.json` counts354 newly
retired words. `checkpoint.json.gz` is the map-pending continuation.
`C/<case>` saves C output before comparison. Bit compares184,346B; return/map
compare184,347B complete nonprivate RAM. Ordered values/PCs, architecture and
Device state match. SIMD reads normalize to8B beats. C projects function ABI
and persistent state; original targets preserve full GPR/SIMD/SP/PC/NZCV.

Two zero-retired continuation diagnostics are retained. Unicorn clears W9
during the faulting LDRB W9,[X9,#6F8], invalidating the aliased base in its
after-fault snapshot. Corrected input reconstructs X9 only from immediately
preceding actually retired ADRP8089884, with exact input receipt. No future
register/RAM is used. A wrong live-LR C ABI output is also retained; corrected
C uses the actual uncached return saved atSP+78, matching80D4F14. Neither
checker correction replays original words. Older passed scopes execute0 times.

Command under the existing WSL venv/repository cwd:
`python -B research/vm_bootstrap/early_map_allocate_check.py --case <scope>`.

## Complete four-zone ancestor continuation

`early_map_runtime.md` documents the new complete-constructor/cram ancestor.
Its separate connected API now executes actual `8138D14` random bits, the
32B holes element's short `bcmp_zero`, both real zalloc calls and the complete
map tail through `80D5074`. The ordered Args/DRBG/random-bool producer runs
on that same Bus before either allocation. The new988-word consumer returns
map `AC2BB20`, holes `AC311E0`; full nonprivate RAM, ordered consumer bytes
and architecture events agree with independent C. The older six scopes above
retain their original inputs/results and were not reexecuted.
