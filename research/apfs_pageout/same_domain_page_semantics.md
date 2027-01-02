# Same-domain AVAILABLE page through VM's actual ownership check

The source inventory is the accepted
`runs/sptm-shared-export/20261210T091840.862618Z/continued.ram.bin`.
The actual accepted libsptm initialization stores are restored from
`runs/apfs-shared-metadata/shared-metadata-same-domain-state.json` onto
the retained waitq allocation Bus; the surrounding kernel fixture from
that separate ABI case is not copied. Its SPTM RAM remains in the same
physical domain. The former low-PA free-page experiment is not imported.

The deterministic selector reads the actual40B descriptor table at
SPTM+a5418, counts from+a5410, and requires the literal name AVAILABLE,
kind0, flags0. It excludes all other descriptor ranges, all three
actually used allocator-pool intervals, and any page whose current16B
dense metadata row contains a nonzero byte.

The resulting page is PA **8001b4000**, ppnum **20006d**, dense record
**fffffff0271806d0**. It lies in the actual AVAILABLE descriptor
`800180000 +160*4000`; pool2 starts at page96 and has consumed13 pages,
so page109 is the first unconsumed entry. The PHYS_SLIDE and BootKC-rs
reservations are excluded. Root PA800024000 is page9, kind8, outside
AVAILABLE and already allocated by pool0. `checks.json` preserves the
descriptor, exclusion intervals and actual zero metadata bytes.

The new explicit LAB input is one56B raw `vm_page_with_ppnum` record at
kernel VA **fffffe0000320000**. This is64B aligned, lies outside the
existing resident descriptor array, and packs correctly as a non-array
pointer. The existing resident record/first-ppnum mapping stays intact.
The actual inlined `vm_page_init@810680c..8106838` clears the new record
and writes its ppnum at+30. Actual `vm_page_release_startup@8106ccc`
publishes its queue links/q_state3 and free_count0→1. Actual colors
parsing consumes the explicit `colors=1` argument and publishes refill4.

Restoring the original pending `vm_page_wait@810eba4` Frame now lets the
real page grabber consume that same produced record: free_count1→0,
packed links removed, q_state3→4, physical number loaded from+30.
`sptm_check_inflight@8726ff8` reads the actual same-domain record,
returns status0 and output0.

The next new instruction is DMB ISHLD at810c638, wordd50339bf.
`same_domain_page_ordering.py` admits an explicit one-PE serial Normal
memory profile with synchronous-return reads and no asynchronous memory
or device requests. It tracks actual Bus reads, rejects pending/faulted
reads or an active atomic transaction, then publishes a completed-read
watermark before later accesses. Both runs reach the barrier after53
completed read beats. The original DMB word executes unchanged in
Unicorn; the original hook checks the same finite completion contract.

The actual subsequent call **sptm_frame_is_last_mapping@8726e18** reads
the same row's **kind0** at+2. Kind0 is absent from its supported-kind
mask003000007901e880 and is not its special kind23 case. The query
therefore returns **status4**, leaving its zero-initialized output byte
unchanged. The real page grabber takes810c650→810cac0 and calls
**panic@872d078**, which is the final pending body.

This is the actual ownership boundary: unconsumed AVAILABLE kind0 has
not undergone the SPTM handoff/retype into an XNU-owned frame kind.
An inflight0 result does not provide that transition. The existing
kind33→5 request belongs to a different path. The missing producer is
not replaced with a type byte or a successful query. The kmem return
and waitq publication therefore remain pending.

`runs/apfs-same-domain-page/checks.json` records seven targeted original
comparisons with complete GPR/SIMD/RAM/overlay/ordered accesses equal.
Independent readable C matches the finite page producer's persistent
RAM, and separately derives the actual inflight0/status0 and ownership
status4 from the real source row. The initial four successful producer
comparisons and C result were reused when adding the newly reached DMB
and ownership consumer; earlier increments' checks were not rerun.
The ownership-query target body was already covered by the inherited
map; its99 words are now named in source-receipt.json, with0 added words.

`same-domain-page-free-state.json` retains the actual produced free list
before consumption. `same-domain-page-ownership-state.json` retains the
final panic-call Frame, explicit ordering state, original pending
page-wait Frame, and original paused wakeup Frame. These checkpoints
allow a later real ownership producer to continue from the same domain.

```sh
"$PY" research/apfs_pageout/same_domain_page_build.py --artifact-root "$P" --run-root runs/apfs-same-domain-page
"$PY" research/apfs_pageout/same_domain_page_check.py --artifact-root "$P" --run-root runs/apfs-same-domain-page
```

For a previously accepted free-list producer checkpoint, set
`SAME_DOMAIN_REUSE_PRODUCER=1` to execute only the new consumer path.
