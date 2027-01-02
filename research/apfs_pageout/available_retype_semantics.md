# Explicit AVAILABLE retype component and real VM consumer

This increment is **scope=`component-ABI-experiment`**,
**caller=`explicit884c8ABI`**. Every continuation carries
`unmet_boot=['TXM-rx loader property','76300 bit14 publication']`.
The strict real75cc8/TXM-rx chain and its ownership4/panic checkpoint stay
at their previously observed boundary. The component output supplies a
separate same-domain VM experiment; it is not a post-gate boot state.

## Complete actual writer

The component restores the accepted
`runs/sptm-shared-export/20261210T091840.862618Z/continued.json` RAM,
Frame, explicit keys, stack banks and ordered-memory context. Its explicit
function ABI is884c8(name=the actual AVAILABLE descriptor's name pointer,
old_kind=0,new_kind=11), with a local return760f0. There are no new guest
RAM inputs. Neither75d48 nor its enclosing75cc8 runs in this experiment.

Actual884c8 searches the real three40-byte descriptors and tail-calls
87b68. Its160-page AVAILABLE span starts800180000. The real87c50/54/58
check each dense row's existing type; **87c60 changes147 kind0 rows to11**.
The13 existing kind2/kind9 SPTM allocation rows are skipped. The SPTM root
PA800024000 is outside this AVAILABLE span and remains a root.
The selected VM page **8001b4000**, rowfffffff0271806d0, changes0→11.

For each of147 matching pages, actual877a8 walks the existing three-level
root via87100. The saved layout has no valid leaf for these selected
AVAILABLE aliases, so its actual conditional leaf-permission store is
skipped: **PTE writes=0**. It still performs its real maintenance sequence
ISHST→VAALE1IS→ISH→ISB. After147 sequences,87d74 authenticates and returns
to the explicit component return760f0; the next unsupported CNTVCTSS_EL0
read remains pending there. **Flags remain17b**, including bit14=0.

`available_retype_readable.c` independently implements the named lookup,
span/type selection, dense-row writes, PA→VA region lookup, three-level
leaf lookup and conditional permission update. It requests a maintenance
service for each actual VA; the check compares those requests with the
real architecture provider. Full persistent RAM and ordered non-stack
stores match, as do the raw target's complete GPR/SIMD/SP/PC/NZCV, RAM and
ordered access bytes. This new producer executes40629 target instructions,
14517 data accesses and returns through the actual PAC chain.

## VAALE1IS finite backend

The new provider is bound to **86ee0, wordd50883e9**, standard
`TLBI VAALE1IS, X9`. This is **all-ASID**: using each entry's own ASID
removes only the ASID filter. VA, leaf/stage1, translation regime, VMID,
security state,16KiB granule and the issuer's Inner Shareable PE domain
remain selected by the existing validated finite context.

Both **XS0 and XS1** old accesses participate, including old accesses on
already invalid entries. A request with an incomplete matching old access
remains `issued-pending-old-accesses`; the actual following87840 DSB ISH
retains its original wait boundary until all such accesses are complete.
87844 ISB then publishes the new fetch epoch. No access is completed by
the TLBI provider itself.

This component reuses the accepted complete finite inventory: all its
entries are invalid and its accesses complete. For the147 actual new
VAs, selection and matching old accesses are empty. A standard TLBI with
zero selected valid translations is valid and records an issued/completed
request, rather than requiring a fabricated cache entry. Each request is
still consumed by the target's full DSB/ISB sequence. This covers the
explicit synchronous finite backend and its declared PE/domain inventory;
it is not an observation of a running M4 TLB or hardware boot handoff.

## New VM successor

The independent VM experiment restores the already-produced free list
from `runs/apfs-same-domain-page/same-domain-page-free-state.json` and the
original paused810eba4 Frame. It replaces the same SPTM RAM region with
the **whole actual component output**, preserving the same800000000
physical domain. Existing page/queue/metadata publisher checks are reused.

The real wait/grab chain consumes PA8001b4000: free count1→0, queue state
3→4→0. Its actual inflight query returns0/output0. Its actual ownership
query8726e18 reads the producer's kind11 and both zero reference counts,
then returns **status0,last_mapping=1**. Independent readable C derives
that result from the actual row and matches complete query memory.

The grabber's second **DMB ISHLD@810c83c**, wordd50339bf, now uses the same
declared one-PE synchronous Normal-memory read-completion contract as
810c638. It checks no pending/faulted reads, no active atomic operation
and no asynchronous device requests before publishing the read watermark.
The two real DMBs observe53 and94 completed read beats respectively.

The actual page-grab/list return continues into kmem_alloc_guard.
The newly named complete **kmem_apply_security_policy@80c87fc** follows
public XNU10063.141.1 `vm_kern.c:703`: startup_phase=0 takes its real early
return. Actual **vm_map_find_space@80d6b34** then calls the real
vm_map_entry_create/zalloc path8088eb0, corresponding to public
`vm_map.c:2202`.

The next actual resource boundary is **8088ee4**, `LDR X10,[X0,#40]`:
the real zone/stats pair at **kernel+ab61b40/+48 is0/0**, so X0=0 and
the read faults at40. The real allocator has already incremented the
original thread+1a8 preemption count **3→4**. Independent readable C
matches that prefix's persistent RAM and the same failed read. Native's
faulted-read record is preserved; the original-word comparison stops
before the failing instruction and matches all completed effects/Frame.

The page is held by the pending kmem allocation. No kmem return, waitq
table pointer or waitq valid bit has been supplied. The original real
boot-chain ownership4/panic, pending wakeup Frame and page-wait Frame
remain linked from the component continuations. Next is the actual
vm_map-entry zone/allocator initialization or an accurately declared finite
zone resource; it must produce the zone pair before this allocator read.

The [real zone producer](map_entry_zone_semantics.md) now executes
vm_map_init/zone_create_ext and lets a fork of the retained caller consume
the published zone16 self/stats. Its empty-zone expansion reaches the actual
early_random call; the original failed Frame and held page remain archived.

## Checks and continuations

Only the new producer/consumer paths were checked: one full SPTM writer
comparison and six targeted VM successor comparisons. The readable C
checks cover the full retype persistent state, owned query and terminal
map-entry allocator prefix. The earlier real boot-chain branches and
page publisher checks were not rerun.

* Producer: `runs/apfs-available-retype/{checks,continued}.json` and RAM.
* Owned query: `runs/apfs-available-retype-vm/component-owned-query-state.json`.
* Final resource boundary:
  `runs/apfs-available-retype-vm/component-map-entry-state.json`.
* Detailed new results: the same VM directory's `checks.json`,
  `continued-checks.json`, `kmem-checks.json`, `map-entry-checks.json`.
* Source binding: producer `source-receipt.json` and VM
  `source-receipt.json`/`target.asm`; the two new kmem helpers add180 words.

Fresh reproduction:

```sh
"$PY" research/apfs_pageout/available_retype_check.py --artifact-root "$P"
"$PY" research/apfs_pageout/available_retype_vm_build.py --artifact-root "$P" --run-root runs/apfs-available-retype-vm
"$PY" research/apfs_pageout/available_retype_vm_check.py --artifact-root "$P" --run-root runs/apfs-available-retype-vm
"$PY" research/apfs_pageout/available_retype_vm_continue.py --artifact-root "$P" --run-root runs/apfs-available-retype-vm
"$PY" research/apfs_pageout/available_retype_kmem_check.py --artifact-root "$P" --run-root runs/apfs-available-retype-vm
"$PY" research/apfs_pageout/available_retype_map_check.py --artifact-root "$P" --run-root runs/apfs-available-retype-vm
```
