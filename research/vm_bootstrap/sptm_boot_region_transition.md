# Descriptor-produced SPTM-ro reclassification

The fixed T8132 SPTM image supplies729F8 and884C8. The new
`sptm_boot_region_transition.c` implements93 bound words and uses
caller-owned full-state services for the actual6DC94 string comparison
and87B68 retype tail call. It checks phase bit8 and bit17, scans its own
40-byte descriptor inventory, matches names and reads the selected PA/page
count. PACIBSP, AUTIBSP and RETAB use the retained actor's CPU and keys.

The current scope is an explicit729F8 function ABI on each actor's retained
UAT state: only PC is selected. It preserves the active I/O frame and
does not represent a real return from I/O to main. No phase, region,
metadata or register values are supplied.

| Continuation | Original instructions | Ordered accesses | Actions | Actual boundary |
| --- | ---: | ---: | ---: | --- |
|729F8 ->884C8/strcmp |779 |193 |47 |87B68 pending |
|87B68 ->877A8/87100 |469 |129 |5 |8783C BL86C4C |
|86C4C dispatcher |75 |24 |5 |RETAB to87840 |
|87840 return/next-page loop |102 |25 |3 |87D20 BL877A8 |
|Remaining pages and returns |9077 |2557 |221 |72A4C BL788B4 |
|788B4 prefix and72440 lookup |904 |309 |33 |78C50 BL94A44 |

The descriptor produces PA3004EC0000,23 pages, expected kind2 and new kind3.
The second stage changes the first matching page's metadata and PTE and
executes the original DSB. The third stage reads the real root metadata,
selects VAALE1IS/D50883E9 and issues it on the retained software CPU before
the true return. These stages cover11406 original instructions,3237 ordered accesses and314
architecture actions, with all2695576 mutable bytes and known CPU/source
state matched. The full23-page scan changes19 kind2 pages to kind3 and
preserves one kind8 root page and three kind9 page-table pages. The original
87C58 comparison skips those four pages. All19 selected pages execute their
actual permission update, DSB, VAALE1IS and writer RETAB. The retype RETAB
then actually returns to72A1C; the helper reaches72A4C BL788B4 and retains
that CTRR callee. Its new32-word bounded entry model then executes the
actual72440 DT lookup and reaches78C50 BL94A44 because the current input
omits /chosen/lock-regs. The same904-word continuation passes with309
accesses and33 actions. Native multi-PE/DMA completion is unknown.

The original firmware contains a572-byte lock-regs subtree at[20904,21476),
with six nodes: lock-regs, amcc and amcc-ctrr-a/b/c/d. Each node contains
only name and AAPL,phandle; there are no length-flag projections in this
subtree. Its exact original bytes and properties are retained as
`ctrr/fixed-lock-regs-source.json`. The historical post-retype
recipient retains the original missing-node result.

### Static J717AP configuration on the first DT recipient

`sptm_io_lock_regs_tree_check.py` inserts the exact 572 bytes at the end
of the raw chosen node and increments its child count from one to two.
The raw input grows from 428 to 1,000 bytes. Both publishers reuse their
own saved pre-DT copy state. The 245-word copy has no physical access to
the ADT reservation. The first initialization returns at 73698 with phase
3, with the subtree at [1864,2436) of the 3,304-byte published tree. The
BootArgs pair and all five bus properties match. The comparison covers
981 instructions, 330 ordered accesses, 34 architecture events, 92,024
mutable bytes, the preserved registers, SP and signed LR.

`sptm_io_lock_regs_lookup_check.py` then calls the configuration parser
directly on each of these early DT states. Both node lookups succeed.
The property lookup at 78958 requests aperture-count. The missing
property leads to the diagnostic call at 78C14. The comparison covers
1,984 instructions, 592 accesses, 59 architecture events and 92,164
mutable bytes. This isolated call branches off before the main layout
continuation. See `Q/sptm-boot-region-transition-live/lock-regs-tree`
and its `lookup` subdirectory.

The same early recipients also support two isolated parser experiments.
Each actor computes the AMCC address from its own serialized tree and
checks that address against its own earlier lookup. The parser arguments
are declared explicitly. The main caller still needs runtime configuration.

| Static input | Original instructions | Accesses | Architecture events | Observed result |
|---|---:|---:|---:|---|
| amcc-ctrr-a | 548 | 189 | 17 | Missing page-size-shift |
| amcc-ctrr-b | 786 | 272 | 27 | Missing page-size-shift |
| amcc-ctrr-c | 1,024 | 355 | 37 | Missing page-size-shift |
| amcc-ctrr-d | 1,262 | 438 | 47 | Missing page-size-shift |
| cache-status-reg-offset on amcc | 969 | 334 | 25 | Required property diagnostic |
| enable-reg-offset on amcc-ctrr-a | 959 | 336 | 26 | Optional property absent, normal return |

The six comparisons include all ordered accesses, translations, known
registers, SP, flags, architecture events and mutable memory. Record
writes total zero. The two name lookups include the formatter's real
wrapper, string scan and output buffer. The formatter retains private
SIMD state. The comparison covers its memory effects and GPR outputs.
The first lookup and these six calls collectively exercise 50 of 268
setup sites, 57 of 127 register parser sites, 36 of 99 child parser
sites and all 15 wrapper sites. These counts use unique instruction
addresses within each function. Full configuration publication remains
pending. Evidence is under `lock-regs-children` and `lock-regs-properties`.

`vm_sptm_dt_config_reference` connects both parsers, the formatter,
lookup, property and checked copy services on the caller's bus. On the
second DT recipient, a separate configuration call follows 1,984 original
instructions to the same missing aperture-count diagnostic. Two isolated
copy calls move 8 and 128 bytes of the published subtree to private
scratch space. The scalar path takes 22 instructions and the vector path
takes 41. Both reproduce the source bytes, return value, ordered accesses,
known GPRs and RAM. These inputs exercise the copy implementation outside
the configuration call. See `dt-config-services`.

The main branch continues independently through the first layout and
page tables. Its 47 table segments include one re-executed segment of
172,344 instructions. Ordered input checks allow reuse of the other
5,903,175 instructions. The independent C side reproduces 2,577,598
memory accesses, 149,518 architecture events and 13,287 distinct mapped
pages. After relocation, the second initialization consumes the expanded
20,564-byte software ADT. CPU 0 lookup returns with the original 572
bytes still at offset 1,864 on both sides. See `lock-regs-tables`,
`lock-regs-context`, `lock-regs-relocate` and `lock-regs-io/cpu`.

The ten-stack return, 88-entry range table, SART translation, NVMe
queue publication and owner dispatch now reach the UAT callback. The
original and C paths retain identical serialized lock-regs, sart-ans,
ans and sgx subtrees at offsets 1864, 3304, 3588 and 5424 at all three
checkpoints. The callback executes 5,959 instructions with 1,270 ordered
accesses and stops on the missing runtime `gfx-shared-region-base`.
See `lock-regs-io/{inherited-static-subtrees,sgx-chain-checks}.json`.

Evidence is in `Q/sptm-boot-region-transition-live`, its `retype` and
`retype/tlb` children. The checkers preserve both actors' complete input
and output. The later `retype/tlb/finish/complete` child preserves the
remaining-page execution and every nested service return. Read-only guarded
source projections are carried per actor; the executed helpers perform no
guarded register writer.

The additive `sptm_boot_region_writer_return_reference` executes the
same six original87840..87854 instructions and reports only its own
authenticated87D24 return. The outer loop consumes the complete returned
state from this service. Per-call saved-register tags come from that
writer's actual input mask. The original retype/helper frame masks remain
those from each actor's saved prologue inputs.

`RegionReads` binds the new guarded/control MRS words to the retained
software banks. The fixed m1n1 header resolves D538B188 and D538B1A8 to
CTRR_C_CTL_EL1 and CTRR_D_CTL_EL1, respectively. The helper reads the
previously produced zero C/D controls and its own GXF/TPIDR values before
calling788B4. This path supplies no hardware register value or completion.

`sptm_main_io_return.c` separately implements the49 bound words74FC4
through75084, with required-DT and PA-to-VA service interfaces. It is
prepared and compiled, with zero guest execution. Its real caller must first
finish UAT/GPU and execute the I/O epilogue8AC2C/8AC3C/8AC44. That epilogue
restores outer X20/X28; the current I/O X28=10000000 was produced at89F14
from mem_size. Replacing those registers would skip the original producer.

## Exact AMCC runtime configuration required after the static node

The remaining788B4 body next queries the amcc child at78920. Its first
mandatory missing runtime input is aperture-count. The fixed original
DeviceTree contains none of the following runtime keys.

| amcc property | Query BL | Length | Constraint / destination |
| --- | --- | --- | --- |
| aperture-count |78958 |4B at78968 |at most16; A51B8 |
| aperture-size |789B0 |4B at789C0 |nonzero if count nonzero; A51BC |
| plane-count |78A10 |4B at78A20 |at most16; A51C0 |
| plane-stride |78A68 |4B when present at78A78 |missing publishes0; A51C4 |
| aperture-phys-addr |78B20 |count*8B at78B3C |u64 array copied by6DC30 to A51C8, capacity80h |

If plane-count exceeds1, stride must be nonzero and its product with the
count must fit u32 and aperture-size. Missing required scalar fields reach
78C14 BL94A44; wrong scalar lengths reach78BFC, count limits78C38, zero
aperture size78C84, bad stride78ADC/78CE0, missing/wrong address array
78CA0/78CC4. These later body words have been statically located and have
not been added to the bounded32-word implementation.

The actual78B74 call to78CE4 reads required4B cache-status-reg-offset,
-mask and -value through78D64/78DC0/78E20, publishing A5248/A524C/A5250.
Calls78B88/78B9C/78BB0/78BC4 to78EE0 handle amcc-ctrr-a/b/c/d; each
requires a4B page-size-shift and lower-limit/upper-limit/lock register
offsets and masks, plus lock value. Optional enable and write-disable
offsets require their mask/value when present. The four records occupy
A5254/A5294/A52D4/A5314, stride40h. Only78BC8 publishes initialized bit0
at A5358 after all these original consumers succeed.

Pinned m1n1 `proxyclient/m1n1/hv/amcc.py:17` reads this same ADT
configuration before constructing VirtualAMCC; `adt.py:266` declares
the address-array format. Both are consumers. The runtime publisher and
its actual configuration are the next missing producer.
