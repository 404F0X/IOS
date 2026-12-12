# SPTM post-CTRR descriptor publication and actual layout dispatch

`sptm_boot_post_ctrr.c` implements real `S+74EFC..74F90`,
S=`0xFFFFFFF027000000`, directly linking the existing883D4 descriptor
publisher and72858 required query. It stops on the actual
`74F8C BL88770` layout initializer call; no successful service replaces it.
The structured source algorithm is
`research/sptm_startup_memory/boot_caller.c:sptm_boot_caller_layout_call`.

## Actual computation and products

The copied BootArgs object starts at58258; the consumed fields are
virtBase58260, physBase58268, memSize58270 and topOfKernelData58278.
74F04 reads memSize/topOfKernelData,74F0C copies the latter unchanged to
A51A8 (`firstAvail`). These fields' actual earlier writer is the complete
488-byte BootArgs copy at73690; this module does not implement that copy.

|Actual call|Literal name /kind|PA|Pages (lowW3)|
|---|---|---|---|
|74F38 ->883D4|AVAILABLE /0|topOfKernelData|`((memSize-firstAvail+physBase+3FFF) mod2^64)>>14`|
|74F70 ->883D4|PHYS_SLIDE /11|physBase|`((TXM-ro.base-physBase+3FFF) mod2^64)>>14`|

Between those calls,74F48 performs the real required `TXM-ro` query; its
metadata comes from the same raw source21 analysis ADT as the CTRR producer.
Both descriptor flags are zero. Source literals at6A60/6A6A are exactly
`AVAILABLE\0PHYS_SLIDE\0`; the names are not BootArgs descriptors.

After both returns,74F78 executes serialized `LDSETL X8,X8,[X28]` with
operand8, preserving its actual read/write order. An already-set bit3 still
commits the write, then branches75198 ->74B00, stores all24 diagnostic bytes
and leaves74B18 ->94A84 pending. Otherwise74F80/84/88 reads the four real
layout arguments `(virtBase,physBase,firstAvail,memSize)` and74F8C dispatches
to88770. The model retains this actual pending ABI with argument mask0xF.

## ABI

`vm_sptm_boot_post_ctrr_reference(bus,entry,x,sp,return_pc,profile,invoke,opaque,r)`
accepts74EFC and profile7: explicit serialized single-PE Bus, inactive PAuth
and opaque returns. Actual live caller inputs include X21, X28, FP and SP.
X19, X22, X23 and all argument calculations used here are produced by C.
The result includes firstAvail, AVAILABLE/PHYS_SLIDE page counts, completed
descriptor count, observed inventory count/row, query count, old phase and
the independently read four layout arguments, alongside exact strict/pending
and access counters. It does not provide a complete architecture Frame.

The checker exports `bind(k)`, `Result`, `declare_inputs(k,c)`, `abi(c)`,
`fixture(parent,k,...)`, `reference(lib,c,w,d)` and `build(out)`.
Declaration adds only original immutable literals and raw A51A8 output
storage, checking immutable overlaps and retaining recipient-owned bytes.
It does not supply BootArgs fields or caller pointers by default.

## Same-Bus continuation and explicit software cases

All inputs start with the saved raw source21 CTRR component ABI. The existing
main-caller chain before that explicit gather entry is still outside this
fixture. The original target prefix is reused only after identical entry
CPU/profile, every executed word and every ordered read replay, plus equal
community/maintenance/source-bank contracts. No old target is rerun.

The original alone resumes its own actual74EFC Frame, RAM and community
bank checkpoint. C starts with the same raw input bytes, independently
executes all twelve CTRR queries, checks, publications and architecture
actions, then calls the new C block on the **same Bus and bank**. No original
Frame, output RAM or pending arguments supply C inputs.

Default native protection still stops at766C0 and never enters the post
block. The unchanged community input reaches74EFC and stops after2 new
words at74F04 reading absent memSize58270, width8.

The partial software case explicitly adds only four raw numeric copied-
BootArgs fields: virtBase=S, physBase=`3000000000`, memSize=`10000000`,
topOfKernelData=`3000100000`. They are an independent software function
input, not a complete BootArgs object or a native copy result. This case
produces both real descriptors and retains the inherited unprovided X28
canary. Actual CPU execution then raises its unaligned atomic exception at
74F78 before reading data. The saved target/C stop status3 with raw word
F8683388; prior descriptor writes remain. `CPU-alignment-boundary.json`
retains the original harness exception and the narrow strict-boundary fix.

The positive software function ABI additionally declares just
`X21=S+58260` and `X28=S+A53F8` at the new74EFC component entry. The original
retains every other register from its own predecessor Frame; C uses those
two declared inputs and its own preserved caller inputs. This is an explicit
software function dispatch, not a claim that the earlier main caller has
produced these registers. Aligned LDSETL executes in the original Unicorn
CPU; C independently performs its serialized transaction.

The positive case produces:

- A51A8=`3000100000`;
- AVAILABLE, kind0, PA=`3000100000`, pages=`3FC0`, flags0;
- PHYS_SLIDE, kind11, PA=`3000000000`, pages=`800`, flags0;
- count0 ->2 and phase5 ->13;
- pending74F8C ->88770, return74F90, arguments
  `[FFFFFFF027000000,3000000000,3000100000,10000000]`.

## Saved results

`Q/sptm-boot-post-ctrr/C2/checks.json`: **PASS_SPTM_BOOT_POST_CTRR**,
ten cases, **1281 new original words**,74067 logical reused words
(two unique scopes totaling14787 words),11546 ordered public access beats.
All applicable RAM, caller scratch/escaped diagnostics, exact strict/pending
arguments, architecture events and same-bank states match. Successful
callee services=0; old passed scopes reexecuted=0.

|Case|New words|Real outcome|
|---|---:|---|
|native unknown|0|old766C0 strict protection action|
|copied BootArgs fields absent|2|74F04 strict read58270,8B|
|partial fields, inherited caller unprovided|292|two descriptors;74F78 atomic CPU boundary|
|explicit software caller|298|two descriptors, phase commit;pending88770|
|old phase bit3 set|303|two descriptors;74B18 diagnostic|
|AVAILABLE zero pages|29|884C4 diagnostic|
|count40|38|884B8 diagnostic; no row writes|
|phase bit7|31|8846C diagnostic|
|second descriptor PA storage absent|284|88434 strict8B;count2 and partial second row retained|
|A51A8 output storage absent|4|74F0C strict write8B|

Original inputs/targets, suffix Frames, read proofs, exact source receipts,
independent C states/differences and source snapshots are retained in Q.
The initial C result's human labels for the two page-count fields were
corrected after reading the actual literals. `descriptor-name-correction.json`
records this; C2 uses `available_pages/physical_slide_pages`. Historical C
and original inputs/targets remain intact; the input equality check
normalizes only that one human source-role annotation, preserving exact raw
bytes, ABI, Frame and source proofs. This correction executes zero original
words.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_post_ctrr_check.py
```

The next actual callee is88770. Its mapping inventory/workspace/backing and
BootArgs-copy/caller-register producers must come from the same recipient.
Native protection/MMU/host state remains unknown; the earlier source-loader
continuation still lacks its required BootArgs runtime blob/final DT.
