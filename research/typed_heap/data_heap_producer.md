# Data/shared heap prerequisite: actual permanent-zone producer

The current early-map component Bus has real zones15..18, three crams,
Args/PRNG production and a returned map/holes object. It has no permanent
zone1 slabs or native kernel_map/BootArgs inventory. The data/shared heap
constructor must first allocate `kalloc.16` from zone1 before reaching its
first `zone_create_ext` callback. Map-zone elements cannot satisfy that
permanent allocation.

The new implementation advances this earliest concrete producer once:
actual `zone_init` permanent-call block8731B5C, followed by reserved-zone
construction and its original permanent callback808ADB0. It consumes the
same early-map Bus's already-produced reserved defaults, tickets, thread,
CPU ordinal and startup stats address. The original pending vm_map_init
Frame/strict87351A0 is retained. This is an independent upstream function
component; it does not advance native startup ordering.

`data_heap_producer.c` directly calls existing
`vm_early_map_zone_reference` for the exact common constructor prefix through
808A6E4, then implements the original permanent-specific flag/geometry and
callback suffix. It does not copy another Bus's runtime RAM or run completed
zone/default/map/PRNG scopes again. The only new policy/loader admissions are
the target's immutable zone1 security declaration and actual format8 callback
record79D3C48, signed using the **already inherited early-map software IA
domain**. Native callback keys remain unknown.

The actual callback reads zone+3C at808ADB4, writes permanent flag100 at
808ADBC, and writes element size1 at808ADC4. Actual constructor publication
808A9E0 writes the self pointer. Both global and zone locks execute their
real unlock operations; thread preemption returns to0.

## Executed results

`Q/typed-data-heap-producer/checks.json` reports PASS:

- Unknown-IA prefix:171 new words, strict at actual BLRAA808A974.
- Callback/publication suffix:55 additional words; full constructor226 words,
  returns to actual caller8731B84. Its171-word prefix is reused, not rerun.
- New10B permanent name-request ABI:30 new words. It reads its actual zone1
  ticket and empty partial head and reaches the real expansion call80851AC
  to808534C. It supplies no allocation address or success.

Total256 newly retired original words. Exact public ordered accesses,
251,693 applicable RAM bytes, architecture/PAC events, strict tuples,
function return and defined pending callee arguments compare with independent
C. All raw targets were saved before C. GCC builds with
`-std=c11 -O2 -Wall -Wextra -Werror`.

Actual newly produced zone1 state:

| Field | Value |
| --- | --- |
| self | FFFFFE000AB61000 |
| startup stats | FFFFFE000AC167D8 |
| flags+3C | B00 |
| element size+34 | 1 |
| partial head+9C | 0 |

`constructor-prefix-read-proof.json` checks every cached read, including
private-stack reads, while replaying actual writes on the full callback
input. It also checks the inherited thread events. Parent map/PRNG scopes
are restored directly without execution. No foreign completed state is used.

The separate10B request is the exact request size/name already produced by
`typed-data-heap-init`: its old table/formatter experiment is not repeated.
This new request runs on the new permanent-zone producer's own Bus; the old
parser/name Bus and its CPU/PAC/RAM are not imported.

## Interfaces and remaining dependencies

`typed_data_heap_producer_reference(bus,entry,x31,sp,caller_return,pauth,
profile,invoke,opaque,result)` accepts:

- entry8731B5C: actual fixed permanent-call block; return8731B84.
- entry8085140: real permanent allocation prefix using X0=zone,
  X1=bytes, X2=alignment mask. This checked scope covers empty page stock.

`profile=1` is the existing serialized single-PE atomic ABI. Authentication
uses `early_map_zone_pauth`; NULL retains the exact BLRAA boundary.
`data_heap_producer_check.py` exports `bind(k)` and header-matching `Result`.
Its private stack is `[09800000,09804000)`, SP09803F00. Its restored
`checkpoint.json.gz` is deliberately the balanced constructor-return state;
the separately saved `allocator-target.json.gz` retains the pending request
with preemption1. Do not resume initialization behind that held allocator.

The new result is a permanent-zone identity/stats/callback producer. It is
not permanent page inventory, a data/shared heap or `kh_zstart` production.
The next native production needs real zone expansion/submaps/metadata and
page backing. Existing early-map initialization remains pending at87351A0
(stolen_count); the actual kernel_map publication and BootArgs-dependent map
sizing remain necessary before native zone_init/metadata initialization.

The exact unchanged higher consumers remain:

- `kalloc_init872D778 -> kalloc_zone_init872F704`: the first name allocation
  must return before creation-block construction872F7F4..872F858.
- Real data `kh_zstart7AD5E76` writer8026980 requires a real created zone and
  callback capture; it is not filled here.
- Full BootKC collector retains strict872E698 on that missing2B field.
- Shared heap construction follows data heap return at872D80C..872D820;
  scratch allocation then requires native kernel_map at872D834.

Run `python -B research/typed_heap/data_heap_producer_check.py` in the project
WSL venv. Source receipts, exact input, raw strict/suffix/constructor/allocator
targets, C outputs and per-case differences remain under the single Q output
directory. Existing result files prevent original-word replay.

## Continued actual zone1 expander: VM submap is the first missing resource

The actual allocator pending Frame at808534C was continued directly with its
original SP09803EB0, X0=zone1, X1=0 and LR80851B0. This is the allocator's
actual empty-head branch, not a separately chosen expander invocation.
`expand-experiment.json` records the hypothesis/expected/rejection criteria
before execution. The previous256-word constructor/request scope executes0
new instructions.

`expand-checks.json`: **PASS**, **83,456 new valid original instructions**.
The raw target precedes independent C. `C/expand/build.log` records the GCC
`-Wall -Wextra -Werror` build, linking the existing
`vm_bootstrap/permanent_inventory_readable.c` SHA/HMAC/DRBG and VA algorithm.
The current thread's options are2, so the new PC-aware context prefix follows
its actual unprivileged zone1 branch. The existing semantic VA helper then
consumes this Bus's already-produced DRBG state. There are no random/allocator
return services or foreign live bytes.

Actual results:

| Field | Value |
| --- | --- |
| expander context | 09803DD0, actual24 escaped bytes compared |
| thread options / final preemption | 2 / 0 |
| original early_random calls | 2 |
| runs / data pages / guard pages | 10 / 10 / 2 |
| guard mask / leading guard | 200 / 1 |
| VA request bytes / KMA | 30000 / 100150 |
| DRBG counter after real calls | 5 |
| first missing read | 80859E0, zone_submaps[0]@79D3B40,8B |

The20 public ordered prefix accesses, all architecture events,24 escaped
context bytes,251,725 applicable RAM bytes, real geometry/counter and strict
tuple match independent C. Crypto and randomized placement use the already
independently validated semantic primitives; their inner memory beats are not
projected as an exact PC access trace. `expand-target.json.gz` preserves the
entire actual original trace and full Frame/SIMD. `expand-checkpoint.json.gz`
uses its **strict_before_frame**, retaining X24=10 before Unicorn's failed
aliased LDR clears that destination register.

The valid new input admits one immutable8B block-header constant at700D928.
A retained harness diagnostic, `expand-diagnostic-overbroad-const-target.json.gz`,
contains83,459 words from the generic crypto image provider admitting a zero
for mutable startup `zone_submaps[0]`. That diagnostic is rejected. The scoped
provider denies79D3B40..79D3B77; the valid target stops before that read and
contains no submap value. No previously passed scope was reexecuted.

`expand-producer-chain.json` saves the actual zone1 branch words/trace and
source chain. This specific zone1 execution reaches VM submap index0 before
`pmap_steal_memory8106340`, `zone_cram_early8731890` or
`zcram_and_lock80870F8`; none of those entries occurs in its trace. Public
`zalloc.c:4313,4764` likewise obtains VA before grabbing, zeroing and mapping
physical pages. The permanent chunk's real page/partial-head writer remains
`zcram_and_lock80870F8` after those operations.

The exact earlier producer is `zone_submap_init87321E0`, with publication at
87323D8 after actual `kmem_suballoc80C8E84` and both guard map-enter calls.
`vm_zone_submap_producer_reference` in `vm_bootstrap/zone_submap_producer.h`
is reusable when those real inputs exist. Its native caller requires
`kernel_map` publication8733F08 after vm_map_init returns, then real
BootArgs/sane_size sizing and metadata initialization before permanent-zone
startup. The complete saved chain reuses `vm-early-submap-runtime/result.json`
as source evidence and executes no old scope. The returned ordinary early
map is not installed as that native kernel_map or zone_submap.

New API: `typed_data_heap_expand_reference(bus,x31,sp,caller_return,profile,
invoke,opaque,&typed_data_heap_expand_result)`, with matching checker
`ExpandResult`. Link `vm_bootstrap/permanent_inventory_readable.c` alongside
the original shared constructor/allocator dependencies.

Continue/check only this saved suffix with:

```text
python -B research/typed_heap/data_heap_producer_check.py --expand
```

The saved target/C outputs are reused. The remaining necessary dependency is
now specifically VM submap0 production on this same ancestor, before any
permanent page inventory can be created. Data/shared heap callbacks and
kh_zstart remain later consumers.
