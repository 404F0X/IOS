# Same cold source CPU through CTRR and the first post descriptor

`Q/sptm-main-ctrr-cold-source/C-v1/checks.json` reports
`PASS_SAME_COLD_SOURCE_CTRR_POST`. This explicit software continuation
executes the pinned original m1n1 VREG_MASKED cases against the existing
cold CPU and host, completes12 CTRR/CTXR writes and the declared maintenance
sequence, and executes the actual76740 RETAB back to74EFC. The source CPU
and its allocation handle stay the same from cold initialization through
every range write/readback. The standard Unicorn/PAuth CPU is distinct.

The run resumes the saved9261-word original before its unretired first MSR.
It executes62 new original words, giving9323 words for the complete current
scope. Original and independent C match2074 ordered VA/PA accesses,321 real
PAuth events,16 source/vendor events,320494 mutable physical bytes, canonical
range values, independent EL12 slots, aliases and exact pending arguments.
Every private frame and signed LR is included. No old guest word executes
again, and no new vendor CPU is created at the CTRR boundary.

## Cold-state continuity

`sptm_ctrr_cold_domain.py` borrows `ctx['domain'].source` and `.host`.
`enable_masked` attaches the opt-in original-case extension to the existing
handle. All register names are mapped from their actual instruction encodings;
the source macro performs the write. No Python range dictionary or Python
mask implements it. The normal native policy remains strict at766C0.

The original-only path reconstructs its own cold source CPU by replaying the
saved original control/PAuth/MMU source-call journal. Each input is that
original's recorded operation and operand; its reconstructed source/host
state is compared with the saved original. No source-state field is assigned
from that snapshot, and this context is never supplied to C. Independent C
executes its own entire cold/main producer lineage on its own backing.

Within each execution, the source handle is asserted unchanged at every
dispatch. Host process allocation addresses differ across independent runs;
the comparison checks their continuity inside each run and compares their
semantic register values. The concrete per-process pointer/slot evidence is
retained in the separate original-case extension experiment.

The only new admission inputs are the explicit pinned source policy and
single-PE Normal-RAM/empty-model-TLB maintenance declaration. Hardware
lock/write-once, instruction/data access enforcement, clusters and DMA
remain unknown. The software result does not admit native protection.

## Actual next boundary: zero AVAILABLE pages

The raw BootArgs fixture publishes physBase3000000000, memSize10000000
and topOfKernelData3010000000, all hexadecimal. This consumes the whole
declared RAM span. The actual74F0C writer commits firstAvail3010000000;
the subsequent AVAILABLE page calculation is zero. The real883D4 publisher
therefore calls884C4→94A84 before appending a row. Both original and C retain
the previously produced20 descriptors and this committed firstAvail value.
This case reaches the genuine zero-page diagnostic, before layout88770.

The original source21 loader prefix does not supply the final top value.
Its21 allocations stop at RTBuddySeg with used7058000; guest_base+used is
only the current prefix cursor3009058000. Pinned m1n1
`proxyclient/m1n1/hv/__init__.py:2252` passes
`self.guest_base + image_size` to `_write_boot_args`, whose1830 writer
publishes top_of_kernel_data. Full sequential allocation2143..2158 and the
optional SPRR pool2160..2161 must precede that value. The current fixture's
RAM-end declaration is explicit at `sptm_boot_publication_check.py:137`.
RTBuddySeg/SEPFW/preoslog/extra BOOT_BLOBS and pool inputs are still missing;
a final heap top must come from that producer rather than the maximum of
known image ends.

The original experiment initially aimed to reach layout. Its saved hypothesis
and observed zero-page result are retained. Raw fields were kept intact after
the diagnostic. Native runtime BootArgs/resolved ADT remain upstream inputs.

## Files and reuse

`sptm_main_arm_io_ctrr_check.reference` accepts optional `vendor_factory`
and `continuation` hooks, freezes its own result before the child, and keeps
the default unknown-vendor behavior. `sptm_main_ctrr_cold_source_check.py`
uses those hooks to invoke the actual post producer on the same Bus.

Results use the Q-to-G junction `sptm-main-ctrr-cold-source`, retaining raw
input, original cold-source replay, target CPU/RAM/trace, C snapshots and
full differences. The opt-in source adapter comes from
`Q/sptm-ctrr-cold-source/masked-v1` and earlier source/firmware dependencies.

```
python -u -B research/vm_bootstrap/sptm_main_ctrr_cold_source_check.py
```

Changed C requires a new reference name. Existing targets/results are reused.
