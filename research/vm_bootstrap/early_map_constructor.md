# Reserved VM zone constructor continuation

`Q/vm-early-map-constructor/checks.json`: **PASS**, **528 newly retired original
instructions**. The unknown-IA slice retires21 words and is reused as the
software-IA continuation's prefix; it is not executed twice. Independent C
matches116 ordered nonprivate accesses and all183,922 retained nonprivate RAM
bytes for the full slice, and7 accesses for the strict slice. PAC and MRS events
also match. No previous ID15 constructor or cramming instructions run.

## Exact same-Bus order and API

Input is `vm-early-map-inventory/cram-input.json.gz` with its actual
`retained_initializer_frame@808A8B8`. This is the **pre-cram** ancestor; the
later successful ID15 cramming output is not an input. The earlier PMAP_STEAL
producer, phase5 and ID15 constructor are already present. The saved W8 is5;
resume begins with the security LDRH and does not repeat `808A8A8`'s phase read.

`vm_early_map_constructor_reference(bus,registers,sp,pauth,profile,invoke,opaque,result)`
finishes ID16, executes the original ID17 and18 constructor algorithms, and
retains the real first-cram call. `early_map_zone.c` shares its constructor tail
between full entry and saved-frame continuation. The compatible original
`vm_early_map_zone_reference` uses NULL authentication; the added
`vm_early_map_zone_pauth_reference` accepts the caller's explicit auth interface.
The callback algorithm is the existing `apfs_pageout/map_entry_zone_readable.c`
algorithm, now carrying actual callback access PCs and this Bus's real objects.

Results:

| ID | Actual zone | Element size | Callback | Reserve |
|---|---|---|---|---|
|16|`K+AB61B40`|`50`|`80CC070`|`20`|
|17|`K+AB61C00`|`20`|`80CC058`|`200`|
|18|`K+AB61CC0`|`48`|none|existing constructor default|

Each zone receives actual name/stats/geometry/security/ticket/self writes;
publication mask is`70000`. Stats use the same Bus's thread/CPU ordinal and
startup stats table. The constructors return through their actual saved stacks
to `87350EC`, `8735110`, `873512C`. C excludes their bounded private scratch
stack; raw Unicorn executes and preserves the full original Frame/stack.

Final actual Frame is **`8731890`**, entered by **`BL@8735148`**, with
`X0=K+AB61A80`, `X1=K+AC28000`, `X2=4000`, `LR=873514C`.
This is the first real `zone_cram_early` call from `vm_map_init`; no cramming
body is executed in this scope. `checkpoint.json.gz` saves the full Frame,
RAM, architectural bank, PAC/declaration origins and retained caller metadata.
`early_map_constructor_check.restore_checkpoint(directory)` returns
`(saved,memory_dict,frame,architecture)` without executing any prefix.

## Explicit source/PAC inputs and strict boundary

The target21G93 kernel supplies12 compiler-security bytes for IDs16..18,
plus the original4-byte cold-file initializer at `7A65240`, consumed by
`ml_early_cpu_max_number`'s callback calculation. The latter is an explicit
unpatched cold-file component input; native CPU topology publication is still
unknown. Section/file provenance and exact bytes are in `inputs.json.gz`.

The KC's original format8 records are decoded, rather than guessing targets:

- `79D6768 ->80CC070`, IA/address-diversified/discriminator0;
- `79D67A8 ->80CC058`, same encoding policy.

The independent software loader signs them with the existing declared LAB IA
key (`driver_shared_resource.sign`). Actual `808A968` loads the pointer, then
`BLRAA@808A974` uses the full `block+10` address as modifier. The strict target
keeps authentication unavailable and stops at that exact word. The successful
component branch validates with `driver_shared_resource.auth`; two PAC events
are compared with C. No auth-success service or native key is assumed.

Two saved, valid raw prefixes were extended without replay: an initial host
stop confused the saved transient X30 with a function exit, and an unbound
`808AA54` stats continuation required a code-only window extension. Their targets
remain saved; `complete-target.json.gz` aggregates the exact new suffixes.
The final cram entry has a zero-retirement pending-callee receipt, retaining
the actual entry Frame rather than pretending `vm_map_init` returned.

Public source: XNU10063.141.1 `vm_map.c:1165..1200`, `zalloc.c:9434`.
Restoreable artifacts, source words, input/admission records and saved C output
are in `Q/vm-early-map-constructor/`. The native IA key/topology remain unknown;
the next executable operation is the same-Bus first cramming call above.
