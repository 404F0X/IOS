# Own-ANE typed allocator startup

Status: **EXCLUDED_SCHEDULE_DIAGNOSTIC**. The 884-word result is an independent
component scheduling experiment. Its source already has the suspended
permanent allocator registered as this same thread's zone expander. It cannot
establish an unmet turnstile dependency in native startup order.

In the source VM checkpoint, `zone@K+ab61000 +20 = 7a7ca0`, whose `+8` thread
is `K+ac15d88`, equal to TPIDR_EL1. The original allocator is paused at
`80859e0`. The ticket `zone+80 = 02020144` is free (owner=next=2); the injected
startup takes it to `03020144`. Its refill finds the retained expander at
`8085568`, obtains the same thread as inheritor at `808545c`, and enters the
blocking protocol at `80854fc`. The scheduling conflict is the suspended
same-thread expansion, not a pre-existing busy ticket.

Fresh entry from this source returns `NEEDS_PRE_EXPANSION_STARTUP_STATE`
before changing Frame/RAM or running target code. Historical checkpoints are
available through `prepare_typed(..., restore_diagnostic=True)` for exact
read-only recovery; `run` rejects them. `typed_init_admission_check.py` checks
both paths with zero target instructions. Reconstructing the initializer
lifecycle requires an ancestor before the original permanent allocation.

The real enclosing initializer is `kalloc_init` at `K+872d778`, registered by
`STARTUP(ZALLOC, STARTUP_RANK_THIRD, kalloc_init)` (`osfmk/kern/kalloc.c:2006`).
Its authenticated startup-record function field is `K+ac6fe60`, resolving to
this exact target. `kernel_startup_initialize_upto` invokes each startup
record's `func(arg)` (`startup.c:410`); this record's macro has a NULL argument.
The callback has a `void` C signature and consumes no incoming argument.

This experiment declares that complete callback's function-entry ABI on the
retained ANE VM Bus. The parent's live VM Frame at `K+80cc078`, pending ANE
allocator, thread/CPU/SMR and AP PAC contexts stay in the checkpoint. Startup
dispatch and preceding startup callbacks remain dependencies. The independent
LAB stack is `6d000000..6d010000`; caller-saved input registers are explicit
poison and the callback's return sentinel is `7fff2000`.

The actual producer chain for the pending H11ANEThermalSensorEntry view is:

```
kalloc_init                       872d778
  heap configuration/name zones  872f704
  scratch allocation; fixed type initialization; scratch clear
  kalloc_type_view_init_var       872f144
    kalloc_type_view_parse        872f300
      Fileset view_copy(VAR,false)872ee28
        KT_PROCESSED OR/store     872ef98/872ef9c
        data-view zone selection 872d97c
```

All six complete functions are bound to the target; the map additionally
contains complete snprintf/putc and the reached blocking/turnstile helpers
(10 functions, 936 words). Only two cold heap-ID bytes (`02`, `01`) are admitted
from their actual declarations. A separate named printf declaration,
`_doprnt_truncates = FALSE` (`printf.c:232`, no public-source writers), is
admitted before its first read. No typed view, kh_zstart, heap pointer, zone
pointer or turnstile inventory receives an image fallback.

Within the excluded scheduling experiment, the target produces scratch capacity 32768 and all 22 size classes
`16,32,48,64,...,24576,32768`. Its first heap name is `kalloc.16`. The real
10-byte `zalloc_permanent` request reaches the existing permanent zone's
refill path (`808534c`), blocking wrapper `8030634`, then
`turnstile_hash_bucket_lock@807cea8`. It stops on the genuine read
`807ced8: LDR W9,[X9,#a30]`, address `K+79d3a30`, the live
`ts_htable_buckets`. This read is reached after the same-thread scheduling
conflict described above. Adjacent table pointers are `K+79d3a38/a40`. The public
producer is `turnstiles_init -> turnstiles_hashtable_init`
(`turnstile.c:792/319`), which parses its boot argument, allocates both tables
and initializes their locks. The source default is not installed as live RAM.

`Q/ane-typed-init/checked/checks.json` records 884 new original-word attempts,
matching all GPR/SIMD/SP/PC/NZCV, complete own RAM and ordered target writes.
Independent readable C checks scratch capacity, all size classes, the name,
permanent-allocation size/ticket/preemption and the unmasked turnstile hash.
The Unicorn harness stops before the failing original LDR: Unicorn's read
hook otherwise commits a destination after `emu_stop`, unlike the native
faulting Frame. The original word and its independently calculated address
are checked before reporting the missing read.

Latest read-only diagnostic state: `Q/ane-typed-init/turnstile-boundary/checkpoint.json.gz`.
Its earlier continuation directories preserve only this new path; old VM,
seed, topology and GXF checks are not rerun. The H11 view flags at `K+7c2f008`
remain absent and the 96-byte typed request remains paused. The root's other
ExpansionData view flags at `K+7ae47c8` are associated with the fixed-view
initialization branch; that branch has not run either.
