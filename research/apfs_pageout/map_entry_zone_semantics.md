# vm_map-entry zone producer and real empty-zone successor

Scope remains `component-ABI-experiment`, `caller=explicit884c8ABI`, with
`unmet_boot=['TXM-rx loader property','76300 bit14 publication']` and actual
SPTM flags `0x17b`. The component uses the accepted same-domain held page
and retype RAM. The actual boot ownership/panic checkpoint stays linked.

`kernel+ab61b40/+48` are **zone16's own `z_self` and `z_stats`**, rather than
a separate site global: `zone_array=kernel+ab60f40`, stride `0xc0`, ID `0x10`.
The actual `vm_map_find_space` load is `LDP X0,X1,[X25]@80d6b78`.

The matching public baseline is the archived `xnu-10063.141.1.tar.gz`:
`osfmk/vm/vm_map.c:1166` (`vm_map_init`), `osfmk/kern/zalloc.c:9230`
(`zone_create_find`) and `:9434` (`zone_create_ext`). Extracted source is
under ignored `runs/apfs-map-entry-zone/public/`; target words and full
function bounds are bound in `source-receipt.json` and `target.asm` there.

## Executed producer

Actual `vm_map_init@8735094` calls actual `zone_create_ext@808a2f8` first for
zone15 `maps` (size208), then zone16 `VM map entries` (size80). Both receive
the actual flags `0x2000000008000000`. The latter's block callback comes
from the firmware's chained fixup at `79d6768`: decoded invoke target
`80cc070`, address-diversified IA, extra discriminator0. The finite loader
input signs that known target with the full field address consumed by the
actual `BLRAA X9,X8@808a974`; it derives no target from an unknown PAC token.
The analogous holes block fixup `79d67a8→80cc058` is retained as loader input;
the execution stops before the holes-zone call.

The target acquires `all_zones_lock@abe4398` by LDXR/CASA, initializes the
38 reserved zone defaults and release-publishes `num_zones=38@ab60f06`.
It increments the real in-use count `abe4490` twice, releases the lock,
sets names and chooses early startup stats because the actual permanent
per-CPU zone's `z_self` is zero. The real current-thread CPU-data pointer
is `0x97000` and its actual signed CPU number is0.

For entry zone16 the target writes:

| Field | Actual result / target writer |
|---|---|
| `z_stats +8` | `kernel+ac169b8`, `808a6e0`, from startup row16 and actual CPU number |
| `z_elem_size +34` | `0x50`, `808a7e4` |
| `z_chunk_pages +38` | `1`, `808a7ec` |
| `z_chunk_elems +3a` | `204`, `808a818` |
| `z_elem_offs +36` | `64`, `808a820` |
| `z_elems_rsv +b0` | `32`, actual `80cc070..80cc08c` callback using `7a65240=0` |
| `z_self +0` | `kernel+ab61b40`, final ticket-lock-held `STR X22,[X22]@808a9e0` |

Both creates return through their actual PAC-saved return chains; producer
stops at **87350ec**, after the entry-zone return. Thread preemption is
3→4→3 around each actual global-lock/zone-lock pair. No slab/cache/free
element is supplied by this producer; zone16 has zero free elements.

## Retained caller fork and new consumer

The archived failure at `8088ee4`, address40, has already cached X0/X19=0
and X1/X22=0. Its real preemption3→4 and complete Frame are retained in
`component-map-entry-state.json` and copied verbatim into the new outputs.

The new experiment **forks the accepted `vm_map_find_space` entry checkpoint**
`component-kmem-state.json@80d6b34` before the old allocation. A separate
explicit function-ABI invocation runs the above real initializer first.
It uses one new 64KiB LAB stack at `0x340000`. The initializer's balanced
preemption operations finish at3; restoring the saved caller entry Frame
then lets the actual LDP consume the published zone/stats. The old faulting
Frame remains suspended, rather than receiving replacement argument values.
The earlier retype, page producers and six VM check cases are reused.

The changed caller enters `8088eb0`, takes the real cacheless slow path
`8089564`, and takes its ticket lock. Free0 is at most reserve32/2, so it
calls real `zone_expand_locked@808534c`. The actual expansion:

* sets current thread `+c0` VMPRIV bit4;
* publishes `zone+20=0x28fc60`, its live on-stack `struct zone_expand`;
* produces context bytes `000000000000000000000600000000000101010000000000`
  (next0, thread60000, pg_wait/vm_priv/clear_priv all1);
* sees its VA queue `zone+a4=0`, enters sequestered VA-run selection,
  releases the real ticket lock and returns preemption4→3;
* executes **`BL early_random@8085718`**, arriving at **81383c4** with
  actual LR=`808571c`.

This is a pending **real function-call boundary**. `early_random` has not
executed its prologue or returned a number. Its actual initializer flag at
`abea7e0` is still0. The next dependency is its lazy Booter-entropy/HMAC-DRBG
initialization and timebase, matching `osfmk/prng/prng_random.c:186`; no seed,
random result, VA run, zone element or kmem return is provided. Free physical
page count remains0 and the original page is held. The original wakeup and
page-wait Frames stay linked in both new checkpoints.

The [early-random continuation](zone_early_random_semantics.md) initializes
the live SHA256 context and reaches PE_get_random_seed's missing SPTMArgs
input. It also implements the actual arm_init copy/publisher slice.

## New check and checkpoints

`runs/apfs-map-entry-zone/checks.json` is PASS for the two new segments:
initializer→87350ec, and changed allocator consumer→81383c4. Each compares
the complete original-word and lifted Frame (including SIMD), persistent
RAM/image overlay and ordered data reads/writes. Independent readable C
matches persistent RAM, ordered persistent stores and the live24B expander
context. Only compiler save areas are excluded from the C comparison.

The new map binds1310 words: full `vm_map_init`, `zone_create_ext`, both
small setup callbacks and `zalloc_item_slow`; the explicitly bounded
`zone_expand_locked` prefix ends at8085730 around its first random request.
The complete zone-expansion function is not claimed as implemented.

* Producer: `runs/apfs-map-entry-zone/map-entry-zone-published-state.json`.
* Consumer: `runs/apfs-map-entry-zone/map-entry-zone-random-request-state.json`.
* APIs: `map_entry_zone.producer()`, `consumer(state)`,
  `restore(json.loads(path.read_text()))` and `save_checkpoint(name,state)`.

Reproduce only these new paths:

```sh
"$PY" research/apfs_pageout/map_entry_zone_build.py --artifact-root "$P" --run-root runs/apfs-map-entry-zone
"$PY" research/apfs_pageout/map_entry_zone_check.py --artifact-root "$P" --run-root runs/apfs-map-entry-zone
```
