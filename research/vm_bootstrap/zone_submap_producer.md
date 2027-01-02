# Target zone-submap producer front-end and publication writer

Target: iPadOS17.6.1/21G93, XNU10063.142.1~1. Public semantic baseline:
`P/sources/xnu-xnu-10063.141.1/osfmk/kern/zalloc.c:10018..10098`,
`vm/vm_map.c:818,1404,1480..1523`, and `vm/vm_kern.c:1060..1100`.
Actual instruction bindings and field offsets come from this target KC;
the version equivalence already established by the project is reused.

`vm_zone_submap_producer_reference` implements:

* `zone_submap_init@87321E0`: ordered size/denominator/minimum reads,
  integer product/division and 16KiB truncation, read-only-region alignment,
  index0 packing-range checks, actual early-owner count/array writes, and
  the real `kernel_map` load.
* Actual `kmem_suballoc@80C8E84` prefix: private address storage, fixed-address
  truncation and parent pmap read. A nonzero pmap stops at real
  `80C8EF4 AUTDA X16,X17`; no stripped/authenticated pointer is supplied.
* Null-pmap path into the original `vm_map_create_options@80D4ED8`, including
  its actual first two zone-view reads at `80D4F08` and strict
  `zalloc_ext@8088EB0` request if those inputs exist. The unimplemented
  continuation after that real allocation stays at `80D4F14`.
* Explicit post-map-enter interior entry `87323D8`: actual publication
  `zone_submaps[idx]=X27`, minimum update, remaining-size subtraction, and
  remaining-denominator subtraction. Both writer indices0 and2 execute.

API and result layout are in `zone_submap_producer.h`. `entry87321E0`
accepts the target's five function arguments in X0..X4 plus complete input
register carrier and incoming SP/LR. `entry87323D8` accepts the target's live
registers and **local** SP; its `+38/+40` locals are real inputs. The latter
is a writer interior ABI with an opaque map argument, not an allocator return.
Only genuine external implementations may answer the invocation bridge.

## Ordered ancestor and new original execution

Evidence: `Q/vm-zone-submap-producer/`.

The ancestor is `Q/avd-communication-zone/thread-publication.json.gz`.
Its actual CPU/thread publication is restored from saved writes, with
preemption0. The future communication-zone descriptor is absent. Thus the
new producer is an explicit function stage **before** zone construction or
the `zone+20` expander. No initialization is inserted into the paused
`80859E0` consumer or an active lock frame. The retained caller Frame and
all93,918 ancestor RAM bytes are preserved in each input.

New private stack/three parameter slots are explicit function storage.
Separate derived ABIs declare cold `early_map_count=0` (public static
declaration), raw owner-array storage, and, where named, an explicit comparison
parent map/null pmap. These inputs are recorded individually in `admissions`.
They are not a completed native `kernel_map` or page inventory. All early-owner
and zone-submap destination values are written by the original instructions.

Seven new scopes execute **399 retired original instructions**:

| Scope | Words | Actual output or strict boundary |
|---|---:|---|
| Original ancestor, index2 geometry |25|`87322C4`, missing early count `AC68DB8/4B`|
| Cold early-owner ABI |43|Count0→1 and owner=`79D3B50`; `873230C` lacks `kernel_map@7AD2798/8B`|
| Explicit null-pmap parent, index0 |126|Real packing checks→suballoc→map-create; `80D4F08` lacks `vm_map_zone@AB61A80/8B`|
| Explicit null-pmap parent, index2 |92|Same true early map-allocation dependency|
| Explicit nonzero-pmap parent |79|`80C8EF4`, unknown AUTDA word `DAC11A30`|
| Publication interior, index0 |17|`79D3B40` receives explicit interior map argument; real accounting stores|
| Publication interior, index2 |17|`79D3B50` receives explicit interior map argument; real accounting stores|

Each original target is saved before independent C. All seven C cases passed
their first execution: ordered applicable reads/writes, all non-spill RAM,
strict PC/address/width and real writer return boundary agree. New producer
locals at `SP+30/+38/+40` are included; only actual private spill areas are
excluded. Original targets retain full GPR/SIMD/SP/NZCV and stack effects.
The initial raw harness needed a lossless conversion of the inherited SIMD
carrier (32 integers→512-byte hex), before any guest word executed; both input
encodings and the zero-execution diagnostic are retained.

`C/checks.json`, `inputs.json.gz`, `source.json`, `*-target.json.gz` and
`C/*-C.json.gz` hold inputs, original words, complete raw targets and C results.
The C allocator and map-enter success-service count is zero. Existing passed
ZALLOC/entropy/VM words are not executed again. `--targets-only` saves missing
new originals; cached targets/C results prevent replay.

## Remaining central-VM dependency

The ordinary same-ancestor path now has an executable real producer front-end
and an exact **early vm_map_zone inventory** dependency, rather than only a
BootArgs report. Complete submap creation still requires the real early
map allocator, pmap authentication and subsequent `vm_map_enter` guard
entries; those are not bypassed by the publication interior ABI.

The previously retained native `pmap_bootstrap` stop remains
`814CA60`, missing `mem_size@AB9BFB0/8B`. Its BootArgs-derived writer has not
run. No native page/slab/metadata inventory or completed zone map is claimed.
No background native/device job is started by this checker; all seven new
scopes and C comparisons have finished.

## Complete map-stock successor and startup ordering

The newer `early_map_runtime.md` branch has completed map/entry/holes stock
and an ordinary map through its actual PRNG/allocator. This resolves the
early allocator implementation/inventory gap on that explicit function Bus.
It does not supply this initializer's native parent or registered VA range.
`early_submap_runtime.md` binds the remaining actual order: vm_map_init must
return past87351A0/87351B0 before kmem_init's true kernel_map publication;
zone_set_map_sizes then needs live BootArgs/sane_size before zone_init and
zone_metadata_init. The newer ordinary map is not assigned to kernel_map.
Those dependency/source receipts execute no old producer or allocator scope.
