# Early vm_map_zone producer and same-Bus map-create consumer

Hypothesis before execution: `AB61A80` is the actual reserved map-zone
descriptor, and `vm_map_init` constructs it before `zone_submap_init` can
allocate a map. An ordered pre-zone ancestor can execute that constructor;
native lock/phase/page inventory stays strict. Separate first-zone function
inputs may expose the true self/stats writers without supplying a map or
allocator return. Each new raw target is saved before its independent C output.

## Exact identity and startup order

`AB61A80 = zone_array@AB60F40 + ZONE_ID_VM_MAP(15)*C0`. This is the zone
structure itself, **not a separate global containing a typed-view pointer**.
The map-create `80D4F08 LDP` reads its `z_self` and `z_stats` fields.
Official `vm_map.h:711` defines `vm_map_zone=&zone_array[ZONE_ID_VM_MAP]`.

Target `vm_map_init=[8735094,8735220)`, identified by direct calls to
`zone_create_ext@808A2F8` and LC_FUNCTION_STARTS:

* `87350C4`: `zone_create_ext("maps"@70559C3,208,2000000008000000,15,NULL)`.
* `87350E8`: map-entry zone, size80, ID16, creation block`79D6758`.
* `873510C`: holes zone, size32, ID17, creation block`79D6798`.
* `8735128`: map-copy zone, size72, ID18, NULL block.
* `8735148/5160/5178`: `zone_cram_early@8731890` consumes stolen
  `map_data/size@AC68D88/90`, `kentry_data/size@AC68D98/DA0`, and
  `holes_data/size@AC68DA8/DB0`. These pages remain absent here.

The real `vm_mem_bootstrap=[8733920,8733AD8)` calls zone-bootstrap at
`87339B8→8731704`, object-bootstrap at`87339F0→8735674`, then
**`8733A28→8735094 vm_map_init`**, then`8733A64→8733E94 kmem_init`.
Its `8733A6C` dispatcher call receives KMEM6; `8733AAC` receives ZALLOC7.
Public correspondence: `vm_init.c:109..140`, `vm_map.c:1165..1201`,
`zalloc.c:9213,9434`. The later ZALLOC `zone_init` performs submap allocation.
`startup-context.json`, `zone-create-direct-callers.json` and `source.json`
retain exact target words, function bounds and the current binding.

## New executed scopes

`Q/vm-early-map-zone/checks.json`:
**PASS_EARLY_MAP_ZONE_PRODUCER_AND_REAL_CONSUMER**,
**1,051 newly retired original words**, six C comparison scopes:

| Scope | New words | Result |
|---|---:|---|
| Exact preserved ancestor, vm_map_init entry |40|`808A364`, missing live all-zones lock`ABE4398/8B`|
| Explicit first-zone C declarations |634|Reserved defaults/count38, choose ID15/used1, unlock; `808A664` lacks startup phase`7A92E04/4B`|
| Ordered PMAP_STEAL completion writer ABI |1|Actual`8730D08` writes caller parameter5 before constructor execution|
| Actual map-zone constructor and next-entry prefix |301|Publishes ID15 self/stats, returns to original vm_map_init; ID16 stops`808A8B8`, missing security`79D69E8/2B`|
| New map-create ABI consumes actual produced zone |39|Real zone/stat loads and existing typed-heap zalloc prefix, actual uncached entry`8089564`|
| Real uncached ticket/free-count suffix |36|Actual available/wired0, no supplied element; requests `zone_expand_locked@808534C`|

The301-word suffix is joined with the634-word original constructor prefix
using `ordered-prefix-read-proof.json`. The phase writer executes on the
initial ancestor first; every cached prefix read is checked against that Bus,
and every original write is applied in order. Those634 words are not executed
again. Likewise the39-word map-create prefix is reused when adding the actual
36-word uncached suffix. Source stages and C outputs remain immutable.

The full constructor comparison covers78 nonprivate reads,301 writes and
108,938B complete nonprivate RAM. The final map-create/uncached comparison
covers9 nonprivate reads,2 writes and109,706B RAM. TPIDR architecture actions,
strict PC/address/width and ordered accesses match. Only actual private spills
are excluded; all saved caller and paused constructor stacks remain in RAM.

Actual field production for map zone`AB61A80`:

* `808A6B0`: name=`70559C3`.
* `808AA8C/AA90/AA94`: same-Bus thread/CPU ordinal selects startup stats;
  `808A6E0` writes **`AC16998`** to zone+8.
* Original granule/division/flags instructions produce size208, chunk pages,
  reciprocal, element count/remainder and VM security policy.
* `808A9CC` takes the real ticket; **`808A9E0` writes z_self=AB61A80**;
  actual ticket unlock returns to`87350C8`, with preemption0.
* `80D4F08` then loads these exact self/stats values. Real `zalloc_ext` requests
  flags`8004`, increments preemption and selects cache0. Actual uncached
  `808959C LDADDA` takes the zone ticket, reads actual `z_elems_avail=0` and
  `z_elems_rsv=0`, then calls `808534C(zone,8004)` at`8089970`.

## Inputs, API and remaining boundary

The branch starts with the already saved pre-producer input from
`vm-zone-submap-producer/inputs.json.gz[0]`. Its RAM and real CPU/thread
publication are the same `avd-communication-zone/thread-publication.json.gz`
ancestor, before the expander or zone_create lock. No later expander Bus,
ticket, map, BootArgs or successful zone is imported.

First-use all-zones lock/count/used and reserved descriptor storage are
separate explicit C declaration inputs, proved by target S_ZEROFILL sections.
The native missing-lock and missing-phase targets remain retained. The new
phase branch declares the dispatcher-completion **side-effect function ABI**
`upto=PMAP_STEAL5`; actual `8730D08` writes it. Sorted records/callbacks and
full native boot are still incomplete. No phase is inserted into a held
expander. The ID15 security initializer`02000000` is the target static field
for this finite first-unused-slot branch; native randomization remains absent.

`vm_early_map_zone_reference` in `early_map_zone.h` accepts the entry,
register carrier, SP/LR, serialized-single-PE profile, same Bus and genuine
next invoke. It handles vm_map_init, reserved normal zone_create, the actual
phase writer, map-create prefix and uncached zero-inventory prefix. It directly
links **`typed_heap/iomalloc_allocator.c`**; its actual zalloc implementation
invokes this component's real uncached algorithm. Defaults and normal-zone
configuration reuse the established algorithms from
`typed_heap/permanent_zone_init.c` and `avd/communication_zone_phase.c`,
generalized to target reserved IDs with PC-aware access callbacks.
Unknown flags/callbacks/contended locks and all successful allocator/map/cram
outcomes remain strict.

`early_map_zone_check.restore_checkpoint(directory)` restores the final
Frame/full sparse RAM/architecture from `checkpoint.json.gz`, host-only.
That current map-create Frame is at`808534C`, preemption1 and its zone ticket
held; it must not receive late initialization. The earlier
`early-map-zone-published-complete-target.json.gz` retains the constructor's
strict ID16 security Frame and its separate live stack. Complete vm_map_init
still needs the other true creation callbacks and stolen-memory cramming;
the original native `pmap_bootstrap@814CA60`/`mem_size@AB9BFB0` BootArgs gap
remains upstream. No map object/page/slab was allocated in this branch.

Two development artifacts are retained: the first declaration adapter used
the generic helper's CC scratch fill instead of the declared C zeros, so its
49-word contention target remains a diagnostic; corrected declarations have
new input/target names. A resume harness initially mistook an interior saved
LR for the outer return sentinel; it stopped after222 correct new words.
The exact live Frame continued79 more words under an explicit outer boundary,
without replay. Original targets remain unchanged. The first complete C
comparison exposed two getter-PC labels, fixed in the suffixed
`*-C-pc-fixed.json.gz`; all other passed C scopes stay cached.

New command from R with the existing WSL venv:
`python -B research/vm_bootstrap/early_map_zone_check.py`.
The obsolete native/old passed scopes are never rerun.
