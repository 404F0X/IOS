Actual alias publishers and PA-backed CPU stacks
================================================

Accepted source boot execution remains stopped at890b0: required SPTM-ro is
absent. Its loader queries and89384..893c8 barriers/TTBR/TLBI transition have
not executed. This new branch is an explicit component ABI after pointer
publication, using the saved target-produced layout and canonical PA bytes.
Its CPU caller entry is the saved87334(1,1,2), LR89714. No old CPU initializer,
caller or376152-instruction layout case is replayed.

Actual producers and pointer order
---------------------------------

Saved receipts identify these target writers, extracted without executing them:

*88af8 initially publishes dense table VA `B+180000`;88b20 saves its allocation
  PA800180000 at59258.88da8 publishes root PA800024000 at5bb30.
*87f70 writes intermediate page-table descriptors.881dc commits the actual
  leaf00200008001b4603 at pre-MMU linear backing address `B+1ae2e8`.
*88658/88660 and8872c/88730 produce PA/VA region rows;886c8 merges the first
  physical range,88678 publishes count2, and actual qsort orders those rows.
  The resulting rows are PA800180000 -> `B+140000`,160 pages and
  PA800000000 -> B,80 pages.

The new branch takes x21/x22/x27 from the saved real88770 Frame. Actual890c4
ADRP produces x20=`B+59000`; then the explicitly staged893cc..89488 block
loads dense PA from59258 and searches the actual region rows.89428 publishes
dense VA `B+140000`;89488 publishes sparse VA `B+20000` from the saved actual
x22=PA800020000. No loader property or final output pointer is filled by host.
Forty-six original instructions execute across these two explicit blocks;
complete Frame/RAM and ordered bytes match original words. Independent C
produces identical pointer-publication bytes.

Storage ABI
-----------

`PABackedMappedView` owns one physical byte array indexed by PA-physBase.
The initial bytes come from the saved pre-MMU backing, with the already
accepted explicit LAB RAM ABI physBase800000000,size400000. The old linear
numeric addresses are backing indices, not a second identity VA mapping.
Published regions resolve every covered target VA directly into that same
physical array. There is no VA mirror, alias copying or identity fallback.
The saved LAB caller stack at `B+3d0000..B+3e0000` is an independent storage
allocation, disjoint from the published VA rows; subsequent stack writes
cannot modify a physical page merely because its backing index has the same
number. Legacy flat-snapshot stack bytes in the unused physical extent are
opaque LAB initial bytes, not claimed as physical producer writes.

This is stateless regional address storage. It does not assert hardware MMU
activation or implement access permissions. The actual table descriptors,
metadata reference counts and mapping mutations still come from target code.
Uncovered addresses stop at their actual accessing PC unless the component
ABI supplies a separate, named storage allocation.

Independent original-word oracle
-------------------------------

Unicorn uses mem_map_ptr into a single canonical physical mmap. For each
candidate VA page it independently walks the saved original root tables by
direct PA indexing and the source-backed level geometry. Its mapping logic
does not call PABackedMappedView.resolve or share the executor's translator.
Its LAB stack has a second, independent mmap. Original instructions execute
against those shared PA pages; PAC instructions use the existing explicit
APIA/B context, and all integer/SIMD Frame fields, physical bytes, independent
stack bytes and ordered access bytes are compared.

The specific formerly failing lookup is now pinned down precisely:

```
table PA                8001ac000
level3 slot offset          22e8
slot PA                  8001ae2e8
old pre-MMU backing index  1ae2e8
new region VA slot       B+16e2e8
actual871d8/878f8 reads  00200008001b4603
actual87908 writes       0000000000000000
```

The slot PA is8001ae2e8, rather than8001ac2e8. The original881dc write receipt
and the independent root walk establish this arithmetic. Under the new view,
numeric VA `B+1ac000` maps PA8001ec000; it is not retained as an identity alias
for the table at PA8001ac000. `source-relations.json` contains the exact saved
writer receipts, original consumers and PA/VA mapping evidence.

New consumer result
-------------------

`runs/sptm-mapped-view/20261210T101358.497415Z/checks.json` is PASS.
The initial default inventory case executes1688 instructions, correctly clears
the actual guard PTE and decrements the table reference count240 ->239, then
stops at86ee0 because the reused backend requires a nonempty invalidation
witness. Independent original words and readable C preserve these same bytes.

The continued phase explicitly supplies this LAB cache ABI:

```
complete=True, provenance=LAB
semantics=stateless-regional-projection-no-TLB-fills
initial_valid_entries=[], outstanding_accesses=[]
```

The already saved finite inventory has no valid entry and all old accesses
are complete. The private architecture adapter admits real VAALE1IS/VALE1IS
on this complete cold inventory, records an empty completed invalidation and
retains the real DSB/ISB windows and fetch epochs. It never inserts a fabricated
valid entry or infers a TTBR switch. The default absent ABI retains the original
strict stop. This extra ABI describes this stateless component, not device TLBs.

The next109085 original instructions finish65 real allocations and65 complete
maintenance requests. Pool2 used13 ->78; final bit9 release changes flags17b
->37b. All ten CPU objects receive their actual stack/context writers:

*89784 writes CPU+420; CPU0 value `B+17c000`.
*8985c writes CPU+428; CPU0 value `B+184000`.
*896ec writes CPU+430; CPU0 value `B+188000`.

The final shared stacks are published at a4eb0/a4eb8/592d0. Complete original
Frame/physical storage/separate stack/ordered bytes match. Readable C reuses
the complete87334 allocator and independently implements unmap, permission,
region conversion and caller data semantics; its complete physical bytes,
65 allocations and65 maintenance operations match the saved new target result.

This case stops at89a8c RETAB, NEED_STARTUP_FUNCTION_PAC_CONTEXT. The
[return continuation](mapped_return.md) establishes that all twelve original
88770 save slots are intact: the staged path inherited a diagnostic SP70
bytes below the enclosing frame. It admits the preserved produced frame as
an explicit component handoff, then actual loads/RETAB return to74f90 and
the real caller reaches the GXF control-write boundary at6b7bc.

Checkpoint format and remaining consumers
----------------------------------------

`continued.json` records the complete Frame, execution/stack/finite/pipeline
state, explicit component/cache ABIs and both storage files:

*`continued.physical.bin`:400000 bytes, base PA800000000.
*`continued.stack.bin`:10000 bytes, virtual base `B+3d0000`, LAB storage.

The previous flat-RAM checkpoint loaders must not interpret this physical file
as a B-based VA dump. Reconstruct PABackedMappedView with the checkpoint's
mapped_view_abi and separate storage. Global594e0 is now the newly published
dense VA. Prior staged SPTMArgs exports belong to their saved old view; a new
constructor/export consumer must republish them before cross-monitor use.

`--extract-recorded` reads saved writer/access receipts only. No old execution
or successful new target phase is rerun to generate source-relations.json.
