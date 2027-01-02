# Early submap predecessor on the complete map/holes Bus

The VA-only hypothesis does not provide a reachable next startup stage on
`Q/vm-early-map-runtime/checkpoint.json.gz`. The complete ordinary map
`FFFFFE000AC2BB20` was produced by the declared
`vm_map_create_options(NULL,0,100000,8)` function ABI. The target's actual
`kernel_map` producer is a different call, with different pmap, bounds and
options. This component does not relabel the ordinary map or install it in
the global.

## Necessary original caller

The actual target's `vm_mem_bootstrap=[8733920,8733AD8)` calls
`vm_map_init8735094` at8733A28 and calls `kmem_init8733E94` at8733A64.
The first call must return before the second executes. The retained
`vm_map_init` Frame is at87351A0:

| Instruction | Actual dependency | Earlier writer |
| --- | --- | --- |
|87351A0 `LDR W10,[X9,#BFC]`|vm_page_stolen_count AB5DBFC/4B|pmap_steal_memory8106340, store8106484 after actual pmap_enter returns|
|87351B0 `LDR W10,[X9,#D94]`|vm_page_wire_count_initial AB81D94/4B|vm_page_bootstrap8735988, pmap_startup call8736484, actual writer87364FC|

Both fields remain unavailable. The three crammed pages do not determine
their earlier global totals. The source bindings are saved without rerunning
the old strict instruction or supplying either count.

## Actual kernel-map and zone order

`kmem_init` first reads early_map_count AC68DB8 at8733EB8, registers the
actual owner `&kernel_map`, then calls `vm_map_create_options` at8733F00
with `pmap=&kernel_pmap_store@AB81820`, min`FFFFFE0000000000`,
max`FFFFFE8FFFFFFFFF`, options0. Only its actual STR8733F08 publishes
`kernel_map@7AD2798`. Current same-Bus storage has neither this global nor
the native pmap/owner inventory. The existing unrelated VFS component's
completed map/pmap RAM is not installed here.

The later startup callbacks add further required inputs:

- KMEM/FIRST `zone_set_map_sizes87320C0` first loads
  `PE_state.bootArgs@7AD5568` at87320D8. Its zsize/default branches consume
  live `sane_size@AB9A148` at8732108/8732114. Both are unavailable on this
  Bus. The genuine size expression is
  `mem_size-(avail_start-gPhysBase)`, requiring physical bootstrap.
- That function's STR87321B4 produces the preliminary
  `zone_map_range.min_address@AC1BE10`. It also computes physical-page-based
  bitmap reservation size; this is not an independently known VA constant.
  KMEM/THIRD `kmem_range_init` places the registered ranges using the
  actual kernel map. Existing source `vm_kern.c:3680..3821` gives that order.
- ZALLOC/FIRST `zone_init8731AC0` loads AC1BE10 at8731B14 and calls
  `zone_submap_init87321E0` at8731B50. The latter loads the true
  kernel_map global at873230C and calls `kmem_suballoc80C8E84` at8732328.
  Its nonzero pmap path includes AUTDA80C8EF4; actual map construction,
  parent entry and both guard entries precede publication87323D8.
- `zone_init` calls `zone_metadata_init8731CC8` only at8731B58, after its
  submap loop. Metadata's8731D00 load needs the produced
  `zone_submaps[0]@79D3B40`. Its later reservations do not replace the missing
  submap stage. The earlier accepted metadata stop is reused, not rerun.

The existing `zone_submap_producer.c/.h` front-end remains reusable once
these actual predecessors exist. Extending its post-map boundary now would
not produce a reachable next native stage; no success callback or invented
parent/VA layout was added.

## Saved result

`early_submap_runtime_check.py` is a static dependency/source locator, not
another runtime checker. It saves:

- `Q/vm-early-submap-runtime/source.json`: exact target words/decoded
  instructions for the caller, count reads, kmem publication, zone-size,
  zone-init/metadata and suballoc prefixes.
- `direct-call-evidence.json`: exact kernel BL bindings and original
  LC_FUNCTION_STARTS extents.
- `result.json`: required order, current field availability, original
  strict Frame, producer addresses and ordinary-map identity.
- `paused-checkpoint.json.gz`: the same complete Bus with its own retained
  vm_map_init Frame restored for a future genuine continuation; the actual
  ordinary-map return Frame is retained separately. No instruction executes.

New original executions0; new C executions0; old passed scopes0. There is no
new executable C front-end because the existing caller algorithm already
stops at the exact required read. The next work is the true physical startup
producer on its existing ancestor, before returning through vm_map_init and
entering kmem_init. Native pmap's earlier814CA60/mem_size boundary remains
the accepted predecessor; this task introduces no BootArgs or physical size.

Public semantic references: XNU10063.141.1 `vm_kern.c:3902`,
`zalloc.c:10018,10115,10309,10400`; target bindings are21G93/XNU10063.142.1~1.
