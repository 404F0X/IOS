# SPTM main CTRR/CTXR gather and range publication

`sptm_boot_ctrr.c` implements real `S+74DB0..74EFC` and the complete called
function `76524..768B4`, S=`0xFFFFFFF027000000`. The existing
`research/sptm_startup_memory/ctrr_range.c` supplies the structured algorithm;
this implementation adds actual access PCs, exact access/diagnostic order,
partial writes and strict architecture actions. Required/property/string
queries directly link the existing SPTM `72858/726A0/strcmp` C implementation.

The main block makes twelve required16-byte `(base,length)` queries and
constructs inclusive ends with wrapping `base+length-1`. It passes eight
register and four real stack arguments at `74EF8 ->76524`:

|Range|Begin property|End property|Published offsets|
|---|---|---|---|
|CTRR-C|CL4-rx|SPTM-rx|58818 /58820|
|CTRR-D|TXM-ro|BootKC-rs|58828 /58830|
|CTXR-A|SPTM-rx|SPTM-rx|58838 /58840|
|CTXR-B|CL4-rx|CL4-rx|58848 /58850|
|CTXR-C|TXM-rx|TXM-bx|58858 /58860|
|CTXR-D|BootKC-rx|BootKC-bx|58868 /58870|

Producer76524 reads the actual58810 skip flag. A nonzero byte returns before
containment, stack-argument reads, publication or system-register writes.
Otherwise it checks59238/59248 against CTRR-C, and59230/59240 against CTRR-D
unless A51B0 is nonzero. It publishes all twelve globals at765A4..76600
**before** rejecting any zero/-1 begin/end or reversed range. Diagnostics
retain their original variadic stack stores and pending94A84 calls.

After successful validation,766C0..76718 writes twelve core range registers.
Their values come from the actual arguments/globals, not hardware reads.
Then7671C/20/24/28 performs ISB, TLBI VMALLE1, DSB NSHnXS, ISB and returns.
CTRR-A/B control reads are outside this block.

## ABI and actions

`vm_sptm_boot_ctrr_reference(bus,entry,x,sp,return_pc,profile,invoke,opaque,r)`
supports `entry=S+74DB0` (internal main gather, normal stop74EFC) and
`entry=S+76524` (ordinary function, normal stop opaque LR). Profile7 means
serialized software execution with inactive PAuth. Main needs SP, FP and the
published query environment at586F8/589A0; its overwritten GPR temporaries
are computed by C. Function76524 takes X0..X7 and SP+0/+8/+10/+18.

The PC-aware Bus reports all memory operations and must explicitly admit:

- action13: MSR, operand is the value; PC identifies the exact register;
- action11: ISB/DSB, operand is the actual instruction word;
- action14: TLBI, operand is the actual instruction word.

Unknown actions stop status3 at the actual PC, missing=instruction word.
Earlier RAM stores and admitted actions remain. Result includes the exact
pending/strict boundary, value, counters, twelve gathered/observed arguments,
defined argument mask, producer entry and committed field-write count.
It does not claim a complete CPU Frame. Normal boundary/return X0, public
accesses, applicable RAM and architecture events/bank are compared.

Checker APIs are `bind(k)`, `Result`, `declare_inputs(k,c)`, `abi(c,entry)`,
`fixture(plan,k,...)`, `reference(lib,c,w,d)` and `build(out)`.
`declare_inputs` adds immutable original literals and raw96-byte range output
storage. Immutable overlap bytes must match; existing output storage remains
recipient-owned. It does not install containment values or a hardware bank.

## Original continuation and explicit function cases

`Q/sptm-boot-ctrr/experiment.json` precedes the new runs. The two template
continuations reuse `Q/sptm-boot-arm-io/T8132-full-template-target.json.gz`
after exact entry CPU/profile, every executed word and all ordered-read
replay proofs. Each reuses14030 words; the original scope is not rerun.
Only the original resumes its own74DB0 Frame/RAM. Independent C starts from
the same raw arm-io input, computes its flag and continues on one Bus object.

The unchanged template ABI first stops after12 new words at72874 reading
absent586F8. The second case adds an explicit function-ABI pointer to the
original serialized `/device-tree/chosen/memory-map` node; after1099 new
words it reaches actual72904 ->94A44 because that template lacks `CL4-rx`.
The pointer is a declared raw-node function input, not a guest lookup writer.

Additional gather/function cases use every original committed memory_map
pair from `Q/sptm-boot-runtime-blobs/plan.json.gz`, serialized afresh as raw
analysis ADT. The standalone74DB0 ABI bypasses the earlier main caller;
the standalone76524 ABI declares arguments, containment/skip inputs and raw
storage. These are separate explicit software component domains.

The source21 gather reaches all twelve real required calls, publishes all
twelve fields, and stops at the first unknown native MSR766C0. A separate
community case constructs a fresh CPU through actual pinned m1n1
`sprr_init_cpu` using existing `Q/sptm-entry-sprr-source/source_adapter.so`.
Its controls are stored separately from native state. Range writes follow
the pinned `VREG_MASKED(...,~0xfffULL)` shadow policy, preserved source
`P/runs/sptm-ctrr-control-source/src_hv_hv_sprr.c:1673..1698` at commit
`1c6e5d8914628250709350418546f6bdc426f8cd`.

The community success case additionally declares one serialized Normal-RAM
PE, synchronous completion, no asynchronous/device observers and an empty
local software TLB. Its16 explicit actions return to74EFC. The same
community bank without this maintenance domain stops at first ISB7671C.
Native protection/lock/MMU/host state remains unknown in all cases.

## Results and artifacts

`Q/sptm-boot-ctrr/C2/checks.json`: **PASS_SPTM_BOOT_CTRR**, twelve cases,
**16460 new original words**,28060 logical reused words (one unique14030-word
scope reused in two recipients),5574 ordered public access beats. All
applicable RAM, caller scratch, escaped diagnostic bytes, strict/pending
boundaries, architecture events and software bank states match. Successful
callee services=0; old passed scopes reexecuted=0.

|New scope|New words|Actual outcome|
|---|---:|---|
|template, absent586F8|12|72874 strict read8|
|template node ABI, absent CL4-rx|1099|72904 ->94A44 pending|
|source21 gather, native bank unknown|7377|12 fields;766C0 strict action13|
|source21 gather, explicit community + maintenance|7410|12 fields,16 actions;74EFC|
|C/D containment failures|23 /34|76754 /768B0 ->94A84|
|CTXR-C zero begin|98|12 fields;76878 ->94A84|
|CTXR-D invalid end /reversed|108 /111|12 fields;76840 /7685C ->94A84|
|late output storage absent|46|765DC strict write8; first7 fields retained|
|compatible skip|16|opaque return;0 range fields|
|community without maintenance|126|12 fields,12 range shadows;7671C unknown ISB|

Individual `*-input.json.gz`, original `*-target.json.gz`, suffix checkpoints,
read proofs, `source.json`, raw source plan, C/header snapshots and differences
are retained under that Q directory. Original targets precede C execution.
`C/build.log` retains the first compiler warning failure; corrected C is in
`C2`. No original scope was rerun for that source-format correction.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_ctrr_check.py
```

The source-loader main continuation still lacks BootArgs in the earlier
runtime module; neither final DT publication nor native protection admission
has been produced. The next actual main instruction after the completed
community slice is74EFC.
