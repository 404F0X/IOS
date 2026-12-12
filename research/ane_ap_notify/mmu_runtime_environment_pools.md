# CEnvironment pool constructors

`mmu_runtime_environment_pools.c` reconstructs the target H16 ANE firmware's
Queue (`341A0/340C4`), Mailbox (`2AF1C/2AE44`), Resource (`34960/347DC`),
Semaphore (`34BF8/34ABC`), Signal (`37378`), Timer (`3AC14/3AB3C`) and
Task (`37E98/37680`) constructors. The source is the original Mach-O payload
`h16_ane_fw_leto_j7x.im4p.payload`, not saved writes or another run's heap.

## Algorithm and composition

* `343DC` calls the existing real `323C4` named-object/registry implementation.
  Each derived constructor then stores its original vtable and publication
  slot. Counts, duplicate slots and configuration are read from the live Bus.
* `34478` constructs the capacity-`count+1` ring using the actual runtime heap,
  allocates each resource from the current method heap with its real fallback,
  clears it through the original `935B4` algorithm and enqueues its pointer.
  Ring headers, modulo arithmetic, wraparound, cell state, ordered plain CAS
  reads/writes and signal/post operations follow `9A4E8..9A7A4`.
* Resource/Semaphore constructors rotate and initialize every allocated entry.
  `3464C` computes its high-water field from a stable `99ED4` head/tail snapshot
  and `9A83C` occupancy. `34A70` returns the actual produced pointer.
* `runtime_environment_pool_take` represents `3464C`'s private `&output` with
  a C local. Its result separately contains the original X0 and resource
  pointer; no software sentinel address or synthetic Bus stack is created.
* The Task constructor builds the original object arrays and index ring,
  copies original static names, initializes its clock-derived rows and obtains
  real pool resources. Clock virtual methods and `A4490/A46EC` execute through
  the owning environment's real invoke bridge. Aligned `93CA8` directly uses
  `mmu_runtime_object_registry.c`'s actual current method/runtime heap logic.
* `9C5B0` and `9DCEC` initialize their real worker and call the retained thread
  factory through a private source-level reuse. `9FF30/9C610` construct the
  once-owned work queue; `9DF50` inserts the actual callback under its recursive
  lock. Task return publication is the original `37C7C/37C80` zero-status path;
  a nonzero `37A94` result retains the diagnostic boundary.

The Task-owned-stack factory reuses the retained boundary-tag allocator,
clearing, timer and accounting continuation algorithms. At every real
`94660/946C4` site it consumes a fresh `94644` counter through the current
Bus, performs active-accounting updates and restores the original DAIF.
`9B3A0`, `94754` and `94760` read their actual CurrentEL/SPSel instructions;
there is no preloaded EL or counter value. The existing old factory's fixed
counter stop is not used by this Task path. Ready-list insertion, comparison
with the live thread and the subsequent scheduler request retain their real
order, including an actual pending `9B764/SVC` boundary when reached.

Missing reads/writes/actions retain previous effects and report the original
instruction. Pointer-bearing signal/wait contention, an exhausted thread
registry requiring the separately owned growth implementation, live-stack
adoption and diagnostic bodies retain exact pending boundaries.

## Validation scope

Only syntax compilation has been performed for these new files:

```text
gcc -std=c11 -Wall -Wextra -Werror -fsyntax-only \
  research/ane_ap_notify/mmu_runtime_environment_pools.c
```

The owning environment checker runs the one new combined target after it has
been saved. There is no separate pool case, generated hardware input,
allocation return service, target-write replay or old experiment replay.
The previous resource/semaphore/owner models supplied algorithm context;
their runtime RAM and opaque allocation services are not loaded here.

The newly reached `3793C → 5524` name-copy call is already covered by
`ep_string`'s bounded branch. The complete pure code window is
`[5524,5674)`, ending at `5670/RET`, with no callee or embedded literal.
Its real `BB0FA` cstring is `TASKTERMINATOR\0`: the observed bound `20`
copies 15 bytes at `5538/553C`, then pads with two eight-byte `5644` stores
and one `5664` byte store. Content and termination are still read from the
Bus; these counts are a static path explanation, not a replay input.

Link `mmu_runtime_environment_pools.c`, `mmu_runtime_object_registry.c` and
`mmu_runtime_sync.c` with the owning environment bridge. The pool source
privately includes the retained thread implementation; do not additionally
link its ordinary `mmu_runtime_thread.c` exports for this composition.
