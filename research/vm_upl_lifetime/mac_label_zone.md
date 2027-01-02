# MAC-label zone4: actual startup producer and inventory predecessors

The actual reserved zone is `zone_array[4] = FFFFFE000AB61240`.
Its size is32 bytes, alignment/quotient reciprocal `08000000`, and its stats
pointer is the field `AB61248`. `security/mac_label.c:40..41` declares
`ZONE_DEFINE_ID(ZONE_ID_MAC_LABEL,"MAC Labels",struct label,
ZC_READONLY|ZC_ZFREE_CLEARMEM)`; `_label.h:72..88` describes owner plus the
platform's policy slots. The actual target declaration, rather than an assumed
platform preprocessor configuration, establishes size32.

## Exact declaration and call

The target KC provides:

| Item | Address/value |
|---|---|
| Name literal |kernel+70B0344, `MAC Labels`|
| Startup specification |kernel+AC6F228, 48 bytes|
| z_var / name / size / flags / zid / setup |NULL / 70B0344 /20 /02800000 /4 /NULL|
| Startup record |kernel+AC7F710, subsystem7=ZALLOC, rank3=FOURTH|
| Authenticated callback field |AC7F718, format8 target8731918|
| Argument field |AC7F720, format8 targetAC6F228|
| zone_create_startup |8731918..8731958|
| Actual constructor call |873193C→808A2F8, zone_create_ext|

The loader's canonical targets in this report are static format8 decoding,
not installed native pointers or an assertion that native IA authentication
has run. The wrapper loads all five constructor arguments from the real spec.
Its z_var is NULL, so the wrapper supplies no separate zone-pointer store.
The descriptor's real self-publication is constructor STR808A9E0.

Relevant public definitions are `kern/zalloc.h:1574..1582,1774..1776,
2490..2511` and `kern/zalloc.c:9736..9745`.

## Real stats branch precedes readonly geometry

ZALLOC/FIRST `zone_init@8731AC0` has record `AC70CB0` (rank0). It runs
before the MAC-label rank3 callback. The dispatcher exposes phase6 while
executing subsystem7 callbacks, and writes completion upto7 afterward.
`zone_init` must finish its submaps and metadata, then actually construct
permanent zone1 and permanent-percpu zone2:

- 8731B50→87321E0: submap initialization loop.
- 8731B58→8731CC8: metadata initialization.
- 8731B80→808A2F8: zone1 creation.
- 8731BA8→808A2F8: zone2 creation.
- 8731C84→8085140: replacement of existing early-zone startup statistics.

At zone4 construction, LDR808A6B8 tests zone2.z_self at `AB610C0`.
The actual ordered startup therefore calls `8085140(zone2,32,7)` at808A6D0;
only its genuine return can be stored into zone4+8 by808A6E0.
Using the early-map branch's static startup-statistics address would skip
this real dependency. Public correspondence: `zalloc.c:9475..9492,
10400..10493`.

After successful stats allocation, target readonly geometry writers are:

| PC | Actual field |
|---|---|
|808A7E4|zone4+34 element size20|
|808A7FC /808A808|zone4+28 quotient /+30 alignment reciprocal08000000|
|808A7EC /808A818 /808A820|chunk pages1 /elements512 /remainder0|
|808A860|readonly submap index1 in security byte79D69B8|
|808A874|reciprocal08000000 and size20 at79D8858/79D885C|
|808A9E0|zone4.z_self=AB61240|

These are statically established expressions and instruction bindings; none
of these runtime values were installed into the mount Bus by this task.

## Inventory and reuse

The permanent allocator8085140 reads its real metadata head at zone+9C
(80851B0); lack of stock takes the actual80851AC→808534C expander.
For readonly-zone stock, that expander has the real VA path at80859BC
(calls80C8148), page-grab path8086068→810C2F0, mapping/population path
8085FAC→80C895C, and8085FC8→80870F8 zcram_and_lock. Public
`zalloc.c:4313..4530,4764..4959` requires genuine reserved VA, metadata,
physical pages and mapping state before those pages become allocatable.
A completed zone descriptor alone supplies no page/slab/cache inventory.

Existing code can be shared after those inputs are produced:

- `vm_bootstrap/early_map_zone.c`: reserved defaults, all-zones lock,
  descriptor selection and real zone2 allocator invocation. Its supported VM
  flag family deliberately stops at808A6E4 for flag02800000; the readonly
  branch and RO size-table writes above must be added when reachable.
- `early_map_cram.c`: actual80870F8 metadata/free-bitmap algorithms;
  zone4 needs its own legitimately produced RO pages/metadata owner4.
- `early_map_runtime.c`: entropy/KISS implementation; its software entropy
  domain does not produce native RO pages.
- `vm_upl_lifetime/thread_ro_initialize.c`: zone3 readonly allocation,
  validation and protected-copy consumers. Zone3(size60) and zone4(size20)
  share zone_create_startup8731918 and zone_create_ext808A2F8, with distinct
  specifications, geometry, metadata owner and inventory.

The existing early-map constructors/crams are zones15..18 using their real
static early pages. Their pages, metadata ownership or completed RAM cannot
be relabeled as MAC-label stock. No special zone4 early-cram startup callback
appears in its declaration: its automatic callback is solely zone creation.

## Earliest required state and saved evidence

The accepted current early-map ancestor remains paused at vm_map_init87351A0
missing stolen_count, with wire_count_initial required at87351B0. Its ordinary
software function-ABI map is not the later kmem_init-produced kernel_map.
`early_submap_runtime.md` already locates the actual predecessors:
native physical bootstrap814CA60/mem_size; stolen/wired accounting;
kmem_init8733E94 publication8733F08; KMEM zone_set_map_sizes87320C0 requiring
BootArgs/sane_size; then zone_init submaps/metadata/permanent stock.
Those established gaps are reused without execution.

Thus no current native INPUT reaches the zone4 creation callback in its real
startup order. This task adds a static source locator and this dependency
chain. It creates no executable C front-end, runtime fixture, allocator
success or zero-stock assumption. The next executable producer belongs on
the same native ancestor before those earlier physical/bootstrap gaps.
After native zone4 allocation, label initialization also requires the existing
SPTM-protected-copy handoff described in `thread_ro_initialize.md`.

`mac_label_zone_check.py` saves static evidence under `Q/mac-label-zone/`:

- `result.json`: actual48-byte spec, literal,24-byte startup record, full
  format8 fields and declaration provenance.
- `source.json`: original words and function-start bounds for startup,
  zone_create_ext, zone_init, submap/metadata, permanent allocator,
  uncached allocator, expander and zalloc_ro.
- `producer-chain.json`: exact writer/call PCs, required inventory,
  sharing boundaries and earlier same-domain state.

Run `python -B research/vm_upl_lifetime/mac_label_zone_check.py` in the existing
WSL venv from R. Report: STATIC_NATIVE_PREDECESSORS_LOCATED, new original
executions0, new C executions0, old scopes rerun0. Existing evidence files
are immutable. No runtime experiment was performed.

