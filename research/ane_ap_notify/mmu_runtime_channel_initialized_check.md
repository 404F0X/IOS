# Initialized channel consumer waypoint

New evidence directory: `../../ane-channel-initialized/`.
`waypoint.json` records **4336 newly retired original words**, entry `7478`,
and the first `11898` Frame **before fetching that instruction**.

The input RAM, Device plan/receipts and DAIF are the completed
`ane-channel-pool-bootstrap/all-pools` producer output. Incoming CPU is the
originally declared host7478 function ABI saved before that producer. These
are two explicit ordered software function ABI stages on one Bus. The
producer's44574 words were not reexecuted, and no new RAM, Device input or
output receiver was admitted. Physical/native execution remains separately
at88F4.

`host-input.json.gz` preserves this new incoming host input.
`actual-host-to-11898.json.gz` preserves complete initial/final CPU/SIMD,
declared RAM, strict/Device state, ordered memory accesses, architecture
actions and original trace. Its harness `returned` flag means the waypoint
was reached; the host function has not returned. `source.json` records the
original code words and their connected/objects/producer sources.

`continuation-input.json.gz` is the literal waypoint CPU and resulting
Bus, entry11898, with the explicitly declared original software caller target
900000 restored as the next scope's harness endpoint. It adds no state and
leaves11898 unexecuted. This waypoint batch executed C zero times.

## Initial producer plus host C composition

The subsequent new composition is complete and PASS at
`composition-C-checks.json`: **49443 cached original words** comprise the
44574-word producer,4336-word host prefix and533-word object-lifecycle
continuation. `composition-target.json.gz` combines their saved effects as
a comparison view, with the explicit producer/host CPU-ABI handoff recorded.
Those original instructions were not executed again.

`runtime_channel_initialized_reference` in
`mmu_runtime_channel_initialized.c/.h` starts from **only the initial
producer RAM/Device/DAIF** and the separately declared incoming host CPU.
It calls the real all-pools producer C, then the connected host C on the same
mutable Bus. It does not load completed producer RAM or later target writes
between calls. `composition-input.json.gz` preserves the actual C input;
`composition-source.json` records the three immutable raw stages and sources.

Its first execution, saved as `composition-C.json.gz`, matches all **7516
ordered nonstack beats**, **21260 declared nonstack bytes**, all Device state
and strict accesses, DAIF, and **15 architecture actions**. The producer makes
78 real allocations. The two consumer registry hook calls execute the actual
environment-hook algorithms. The exact final strict input is an8-byte read
at `11BE8` from `508710`, the **minimum channel-buffer alignment**. The
corresponding writer is `2B874`, fed by `9595C` and original file datum
`D9D7C`; a preceding writer stage is the next dependency.

Run the new comparison with `--compare`; inspect its cached result with
`--compare --cached-reference`. The checker refuses to overwrite an existing
first C output; a changed failed implementation can use a distinct
`--reference-name`. The current first C execution passed, so no corrected
execution or old input rerun was needed. C models the two software function
ABIs' nonstack behavior, not complete CPU/private-stack or native startup.

## Alignment and callback predecessors

The original49443-word composition and all its first C outputs remain saved.
Three independent derived profiles now extend that result. Each raw suffix
was saved before its new whole C composition, and every whole C composition
passed on its first execution:

| Output subdirectory | Preserved original words | Ordered nonstack beats | Full nonstack RAM | Exact final strict input |
| --- | ---: | ---: | ---: | --- |
| `aligned` | 49614 | 7552 | 21272B | `3C098` read `50BE48`,8B |
| `published` | 49883 | 7610 | 21336B | `3C0EC` write `10020808`,8B |
| `published-buffer-prefix` | 49898 | 7614 | 21400B | `95978` read `D9D70`,4B |

All three match15 architecture actions, complete Device state and strict
accesses. The pool producer still computes78 allocations. Their first C
outputs and checks live in each subdirectory's `composition-C.json.gz` and
`composition-C-checks.json`. No completed raw heap/pool state is used as C
input: every C execution starts with its own complete initial software Bus
and executes the actual predecessors and consumer sequentially.

`runtime_channel_aligned_initialized_reference` adds the real12-word
alignment-publication fragment before the existing pool/host software ABIs.
Its initial Bus supplies the original cold4-byteD9D7C datum and uninitialized
8-byte508710 storage. `2B874` produces the actual value8. The implementation
calls the shared `runtime_channel_alignment_reference` algorithm.

`runtime_channel_published_initialized_reference` uses the natural software
stage order **alignment -> all pools ->7314/3C03C callbacks ->7478 host**.
The actual30-word callback caller produces its argument registers and eight
table stores. The shared `runtime_channel_callbacks_reference` executes
those stores after real pool construction. The callback raw target's old
heap/pool RAM is never copied over the new producer output. This reaches
the actual7B24 ->93BEC allocation and construction of the first buffer
object before the absent payload storage stops the original3C0EC store.
The old API/result layouts remain unchanged; both derived APIs have
independent result types. New linking dependencies are `channel_alignment.c`
and `channel_callbacks.c`, using their full `mmu_runtime_` filename prefixes.

## Saved-prefix dependency proof

The derived cases reuse saved retired original words with explicit,
byte-exact proofs in their `prefix-input-independence.json` files. Starting
with unchanged incoming CPU, code, Device plan and DAIF, the proof checks
every successful recorded normal read against the new preceding state,
then applies that recorded instruction's write only to a comparison shadow.
The alignment writer's16B private spill is included: every changed byte is
overwritten by the pool prefix before its first read. The added alignment
global is consumed only after its real writer. Callback stores are applied
between the separately proved pool and host stages. These comparison
shadows prepare saved raw suffix inputs and targets; C starts independently
from the new initial Bus and calculates its own writes.

Only413 new adopted consumer instructions execute across the three derived
suffixes:159 after11BE8,239 after3C098, and15 after3C0EC. The predecessor12-
and30-word targets were already saved by their components. No44574-word
producer or older host prefix was reexecuted. The first159-word raw suffix
attempt exposed an unmapped-page limitation in the old Unicorn harness;
that failed new suffix was executed again after repair. Its separate
`aligned/raw-harness-failures.json` records159 failed-new-suffix words and
zero old-prefix replays. A second setup failure executed zero instructions.
The corrected wrapper maps emulator scratch pages only after configuring
the same MAX CPU. All data still passes through the strict Bus; absent bytes
produce the original missing-access boundary and never read scratch zeros.
No C input needed a failed/corrected execution.

## Final first-record profile and remaining boundary

The last profile adds exactly64B of initiallyCC normal writable storage at
10020800 to a **new initial software function ABI**. It is not a native
shared-buffer mapping, AP-produced payload or VM-producer result. The old
3C0EC failure with no payload backing remains saved. Every retired access
in its49883-word prefix is disjoint from this new64B extent.

The original continuation commits the three actual first-record fields:
buffer+8 and+10 become zero and buffer+0 becomes mode3, affecting the first
24 bytes. It then follows the real61D0 wrapper into95974 and stops at95978
because D9D70's4-byte cache state is absent. The other40 bytes remainCC.
No cache guard, cache operation success, additional native memory or bank
input was supplied. This batch stops here. Native shared-payload/VM production
and the cache-state producer are separate remaining dependencies; Task
construction and the nonempty eight-group completion have not been reached.
