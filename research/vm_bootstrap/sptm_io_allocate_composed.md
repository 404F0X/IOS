# Same-Bus IO allocation and leaf-walk dependency

`sptm_io_allocate_composed_check.py` connects the real SPTM21G101 IO-table
producer `8A004`, its `8A0F4→87334(2,1,2)` allocator call, the allocator's
`87678→877A8(VA,attribute)` permission call and its internal87100 leaf walker.
One fresh raw software byte Bus retains every public write. The actual final
boundary is8713C: strict read of missing root PA global S+5BB30,8 bytes,
where S=`0xfffffff027000000`.

Inputs combine the previously saved **pre-execution**88-row query input with
`sptm_boot_allocate_check.fixture(kind=2,pages=1,pool=2)` raw software inputs.
Every overlapping byte must match. The latter provides physical base
0x3000000000, pool2 first128/used0, raw dense metadata, two software PA/VA rows,
raw destination backing, flags0x100 and kind2 attribute0x2D. The permission
declaration adds only actual immutable page-level geometry. Source roles and
all raw merge overlaps are recorded in each input's `composed_sources`.
There is no completed IO pointer/count, allocation result or old4MiB LAB RAM
in the merged input. Root PA/table entries are absent. The default attribute
0x2D is retained; the walker stops before attribute validation or a PTE store.

Original and C execution are independent:

* The original88-row query prefix is reused after equal initial GPR/SP/NZCV/Q,
  CPU model/profile/architecture, every executed word and every ordered read
  are proved against this recipient. All writes are replayed on recipient
  storage. The entire merged RAM is retained; completed RAM is not transplanted.
* New original allocator entry receives **all** fields of the preceding actual
  query Frame. New original permission entry receives the allocator's actual
  Frame. Saved inputs/targets retain initial/boundary/strict-before Frames, and
  `raw_stages` checks exact full Frame continuity. SP at877A8 is querySP−0x80,
  0xA203D80; the strict leaf-walk SP is0xA203CE0. Every stage uses the same
  declared software MAX/CPU3 profile with inactive PAuth/opaque returns. No
  architecture actions occur before this boundary.
* The C side links `sptm_io_ranges.c`, `sptm_debug_header.c`,
  `sptm_boot_allocate.c`, `sptm_page_permissions.c` directly. It starts from
  original raw inputs. Its IO pending's defined X0..X2 supply the C allocator;
  its allocator pending's own X0/X1 supply C permissions. Call SP/FP geometry
  is the actual prologue ABI. Opaque private saved registers are not populated
  from the target. `reference()` accepts no target argument. The pending
  callbacks return failure, and no allocator completion is synthesized.

The intermediate pending calls mark real nested function entries; the final
strict condition is the permission child's missing-root read. Neither allocator
nor IO caller returns. POST8A0F8, IO copying/sorting and Args publication are not
executed in this composition.

Result: `PASS_SAME_BUS_SPTM_IO_ALLOCATOR_PERMISSION`, one case:

| Item | Result |
|---|---:|
| New original allocator words |1408|
| New permission/leaf words |29|
| Reused query words |87821|
| Total logical words |89258|
| Ordered public accesses |10553|
| Applicable RAM bytes |402393|
| IO count actually written |88|
| Pool2 used actually written |1|
| Dense metadata kind actually written |2|
| Actual page zeroing |16384 bytes at0xB600000|

The selected physical page is0x3000200000. IO pointer59130 retains raw0xCC
storage because its writer is after the allocator returns. Public ordered access
beats, all declared non-private RAM, exact strict boundary, intermediate pending
PC/return/defined arguments and architecture sequences match. Private software
caller stacks are excluded from public access/RAM comparison. No successful
callee service, target-output parameter import, native admission or old LAB
inventory is used.

Artifacts are in
`C:/Users/Color_Fox/apple-research-generated/20261210/sptm-io-allocate-composed/`:

* `experiment.json`, `source.json`, `inputs.json.gz`.
* `88-row-to-missing-root-{query,allocate,permissions}-{input,target}.json.gz`.
* `88-row-to-missing-root-query-read-proof.json`.
* `C/88-row-to-missing-root-C.json.gz`, corresponding difference JSON,
  `C/checks.json`, top-level `checks.json`.

The experiment preceded all new original execution. Both new targets were saved
before compiling/running C. Existing component scopes were not re-executed.

Run from the repository:

```powershell
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_io_allocate_composed_check.py
```

The real root-PA predecessor is the pre-bit8 `88DA0→87334(kind8,1,pool0)`
allocation followed by88DA8 publication. The enclosing88770 initialization
depends on BootArgs virt/phys/memSize/topOfKernelData,883D4 descriptors and
BootKC-rs workspace59250/59218. Native loader state remains upstream; no root
page is supplied to bypass that producer.
