# Permanent-zone constructor and page-inventory prerequisites

The retained VFS Bus has spec_check's fabricated permanent head98, stats274000
and old metadata rowa0980. They cannot seed the real early-VM metadata domain.
The next experiment uses the accepted first-heap-name-ready checkpoint,
before its permanent allocator acquired the ticket lock. Old80851c4 and
808d708 strict stops remain separate. Zone1 has no active expander; existing
zone16 expander28fc60, held page and old wakeup stay preserved.

Hypothesis: real zone_init's permanent call block8731b5c..1b84 can construct
the previously uncreated reserved zone1 with real startup stats and permanent
flags, without importing a page inventory. This is an explicit constructor
component ABI; the earlier submaps/zone_metadata_init lifecycle is unmet.
Only old stats/head/free fields become unavailable annotations, not zeroed
bytes. Real stores must publish their replacements.

Actual no-argument zone_metadata_init8731cc8 is tested separately, protecting
the unproduced zone_submaps[0]. Its source order is: complete seven submaps,
zone_metadata_init, permanent-zone constructors, allocator startup. Thus the
whole zone_init must not be nested into the suspended same-thread zone16
expansion. The permanent call block uses a fresh64KiB stack3e0000, real name
70528e2, size1, flags e200000044000020, id1, global callback79d3c38. Only its
immutable invoke fixup79d3c48 is signed by the retained explicit SoftwarePAC
loader ABI; no pointer target is inferred from a token.

Actual inventory writer is zcram_and_lock80870f8. Its real caller is
zone_expand_locked808534c, after it has obtained VA, vm_page_grab pages,
zero-filled them and kernel_memory_populate_object_and_unlock has installed
the mappings. Writer ABI: (zone,addr,pg_va_new,pg_start,pg_end,alloc_size_lock).
For permanent chunks it writes metadata index1/chunk length/alloc size,
then queues the metadata on z_pageq_partial and increments availability,
wired and VA counts. All of those are outputs; no page or metadata row is
provided to this component. Public source: zalloc.c:3922,4764,10115,10454.

## Executed new production and exact boundary

The constructor call returned at8731b84. It published zone1's own address
`B+ab61000`, startup stats `B+ac167d8`, name `B+70528e2`, size1, chunk1,
and flags`b00`; it advanced zones-in-use4→5. Its ticket and preemption
balanced, ending at`1010144` and4. Real allocator8085140 then acquired that
ticket and stopped at80851b0 reading the protected old partial-head field
`B+ab6109c`, width4. The bytes98 remain archived as unavailable inventory.

The separate no-argument metadata initializer stopped at8731d00 reading
unproduced `zone_submaps[0]` at`B+79d3b40`, width8. The earliest required
production is zone_submap_init87321e0→kmem_suballoc80c8e84, using the actual
parent-map range and early VM map/entry/hole inventory on this recipient Bus.
Public source puts that submap stage before zone_metadata_init10115 and the
permanent constructor10453. The later metadata publishers8731de0/8731e00
must consume those actual reservations to establish the new metadata domain.

An explicitly separate `zone_expand_locked(zone1,0)` function ABI starts
from the allocator's actual caller-owned ticket. It does not infer the
unknown-head branch or return the paused allocator. This real producer
created expander`3efe20` (thread60000, pg_wait/vm_priv1), published zone+20,
released its own ticket`2010144→2020144`, and balanced preemption5→4. The
inherited zone16 expander`28fc60` remains active. No whole zone_init/kalloc_init
is nested through that same-thread expander.

The real early_random/HMAC-DRBG path consumed this Bus's already-produced
K/V state, advancing counter6→8. It selected three runs/pages, two guards,
mask4, one leading guard, request`14000`, KMA`100150`. The actual lock caller
then loaded the still-zero submap pointer and stopped at802dc30, address`a`,
width2. This is the next VM-resource boundary. No page or metadata inventory
has been produced yet, and zcram_and_lock80870f8 has not run in this branch.

The retained capsule had lost the immutable image fixup provider. A distinct
46-instruction diagnostic stopped at8137a20 on the raw chained SHA descriptor.
The continuation restores the original target fixup records and reruns only
the two pointer loads8137a18/1c. Descriptor field`ab2f6d0` decodes to
`B+79d83f0`; associated digest-function fields and __chkstk use their real
loader fixup/PAC ABI. No seed, key, output or ready flag is supplied.
`loader_relocations=[]` records zero shadowed-field edits: the image view
performs these rebases lazily. `load()` reinstalls that provider for checkpoints
carrying the loader profile; JSON bytes alone are not the complete image view.

## Saved results and reuse

`P/runs/vfs-permanent-inventory/checks.json` holds six new segments:
15+220+26+148+46+83272 = **83727 original instructions**. Native and raw
executions match complete Frame, RAM/overlay, definedness and ordered memory
beats. The newly bound constructor/metadata scope contains42 words,32 newly
added to the accepted foundation. The single cumulative trace is
`native-effects.jsonl.gz`.

`readable-checks.json` is PASS for independent C constructor, protected-head
allocation, metadata entry, expander context/ticket and HMAC-DRBG/VA geometry.
All persistent RAM/overlay/definedness match; the first four cases also match
ordered persistent stores (103/8/0/13 bytes). Compiler stacks are excluded,
with the actual24-byte expander context checked explicitly. C reruns zero
target instructions. Earlier work-buffer and root/waitq checks are inputs.

Main continuation is `permanent-expander-real-vm-boundary.json.gz`.
`permanent-allocation-needs-real-head.json.gz` preserves the strict actual
allocator branch; `metadata-needs-zone-submap.json.gz` preserves the earlier
producer input boundary. `paused_permanent_allocator`, inherited pending
request/wakeup and source checkpoint fields retain the original suspended
Frames. Scope is NEW_RECONSTRUCTION plus explicit constructor/expander ABIs;
the old c4000 free and historical root/waitq invocation remain separate.

Build/check commands use `--artifact-root P --run-root P/runs/vfs-permanent-inventory`.
`permanent_inventory_build.py` builds the recipient map and word receipt;
`permanent_inventory_check.py` uses successive phase values unset,`expand`,
`va`,`crypto` in PERMANENT_INVENTORY_PHASE. Its saved-phase guards prevent
repeating target segments. `permanent_inventory_readable_check.py` consumes
those saved outputs and compiles only the independent C reference. The public
API exposes `constructor`, `metadata_entry`, `load`, `save`, `crypto_loader`
and the exact addresses in `producer-contract.json`; no other Bus is imported.
