# SPTM DT root initialization and phase publication

`sptm_dt_initialize.c` implements the actual72924..729F8 function as a
structured Bus algorithm. It calls the existing72440 directory traversal in
`sptm_io_ranges.c`, which directly links the actual property, strcmp and
recursive skip algorithms. No successful service supplies a lookup result.

## Interface and actual writers

```c
int vm_sptm_dt_initialize_reference(const mapper_bus *bus,
    mapper_word entry, const mapper_word x[31], mapper_word sp,
    mapper_word return_pc, unsigned profile,
    service_table_invoke_fn invoke, void *opaque,
    sptm_dt_initialize_result *result);
```

`base=entry-0x72924`; all initializer globals, literals and PCs derive from
that base. For a physical image whose linked minimum4000 loads at `ro_pa`,
the base is `ro_pa-4000`. The linked bank is S=`FFFFFFF027000000`.
The lookup is the explicit-base
`vm_sptm_io_ranges_at_reference(bus,base,base+72440,...)` and its nested
`vm_sptm_debug_header_at_reference` dependency.

The caller provides the raw copied-BootArgs DT pointer at `base+582B8`,
its u32 length at `base+582C0`, the wrapper **storage address** at589A0,
raw writable wrapper/node storage, raw whole-root ADT bytes, phase and stack.
The complete BootArgs copy remains an upstream dependency. The actual flow:

1. 7293C/72940 read DT pointer/length; carry at72948 dispatches729F4→79418.
2. 72954 writes the wrapper's pointer/length pair.
3. 72970 calls72440 with `(wrapper,0,base+6B74,base+586F8)`. The actual path
   literal is `chosen/memory-map`;725FC publishes the discovered node pointer.
4. Failed lookup stores its actual return value and dispatches729C8→94A84.
   A zero published node dispatches729D4→94A84.
5. 72990 reads phase;72994/729A0 select2 if bit1 is clear, otherwise4.
   729A4 performs a second read and serialized LDSETL write. Duplicate selected
   bits preserve the atomic write, publish all24 diagnostic stack bytes, and
   dispatch729F0→94A84.

Profile7 retains the existing inactive-PAuth/opaque-return component ABI.
Profile8 performs actual prologue/epilogue Bus accesses and requests:

|Action|PC|Operand|Initial `*out`|Successful `*out`|
|---|---|---|---|---|
|17 PACIBSP|base+72924|raw input X30|caller SP|signed LR|
|18 RETAB|base+729B8|signed LR restored from this Bus|caller SP|authenticated branch PC|

Profile8 saves FP/signed LR at7292C into `[SP-30+20]`, restores both at729B0,
and authenticates with SP restored to its caller value. Missing actions stop
status3 at the exact PAC/RETAB word. An authenticated branch outside the
declared return boundary stops status4 at that branch. The callee's explicit
profile8 implementation uses the same signing/stack/return contract.

The result exposes strict/pending details, access/action counts, discovered
root/length/wrapper/node and the observed old phase/selected operand/new phase.
It does not claim a complete GPR Frame. The Python exports are
`bind(k,base=S)`, `Result`, `declare_inputs(k,c,...,base=S)`, `abi(c)` and
`fixture(k,base=S,...)`. `declare_inputs` preserves recipient raw storage
ownership and verifies immutable overlapping source bytes.

## Saved new experiments

Q=`C:/Users/Color_Fox/apple-research-generated/20261210/sptm-dt-initialize`
is the parent-provided junction to the G results volume.

`Q/checks.json`: **PASS_SPTM_DT_INITIALIZE**, nine new ABIs,4978 saved
original words and720 public access beats. Fresh raw trees include an unused
recursive sibling before `chosen/memory-map`. Cases cover phase1→3,
phase3→7, duplicate phase7, missing path, address overflow, missing DT length,
missing node output, missing phase and missing native copied-DT fields.
The latter stops7293C reading582B8/8. Each original target precedes its C run.
Initial linked implementation sources and binary are frozen under `Q/C`.

`Q/composed/checks.json`: **PASS_SPTM_DT_INITIALIZE_TO_LAYOUT**. One new
recipient starts from the existing raw source21 software input. Its old
wrapper bounds and node-pointer input are replaced by raw A5 output storage.
Only serialized `device-tree/chosen` ancestors are added before the unchanged
source21 memory-map node. This is an explicit function ABI ADT, with no native
finalDT publication claim. The real initializer discovers that same node and
publishes phase5→7. The same recipient then runs CTRR and post-CTRR. Its actual
74F8C BL continuously enters88770, passes the old phase guard, assigns both
descriptor VAs and creates the first pool scalar outputs. It stops exactly
**88A78 reading59250/8**, the unproduced workspace start.

Saved new words are690 initializer +7410 changed-recipient CTRR +298 post
+178 continuous layout =**8576**. Old ordered-read proofs fail on the newly
published whole-root bounds/changed caller state, so no old-domain guest run
is repeated. The initial CTRR attempt used the ordinary-data oracle, which
raised on system instructions before target serialization; its correction is
recorded in `CTRR-action-oracle-experiment.json`. The corrected new recipient
uses the existing CTRR explicit community/maintenance action oracle.

`Q/composed/C-result.json.gz` comes from one C backing: initializer→CTRR→post
then direct existing `sptm_boot_layout_prefix` over the same mutated cells.
Its four layout parameters come from its own post result. **1281 PC-aware
public beats**, architecture bank/events and **5531 applicable RAM bytes**
match. The existing layout data interface produces the same final RAM and
missing workspace address/width; it does not expose complete CPU or per-PC
layout access semantics. Actual layout has42 public beats, the data API36
bulk callbacks. No workspace/root/metadata/page stock is inserted.
Linked composition C snapshots are frozen under `Q/C2`.

The next actual missing producer is `vm_sptm_boot_workspace_reference` at
73878:738CC publishes59250=`BootKC-rs.PA-phys+virt+4000`,738D8 publishes59218,
and real6DCB4 clears the derived range. It requires the actual BootKC-rs
property, copied virt/phys fields and writable backing for that specific range.
The current case preserves these absent outputs and the first strict read.

`Q/active-unknown` holds a separate relocated profile8 unknown-bank experiment.
Its bound PACIBSP requests action17 and stops before any prologue store or DT
read. This tests an unavailable active-PAuth boundary; successful active
sign/auth integration belongs to the root actual-MMU domain.

## Commands

Use the established WSL Python from R:

```text
.../python -u -B research/vm_bootstrap/sptm_dt_initialize_check.py
.../python -u -B research/vm_bootstrap/sptm_dt_initialize_check.py --composed --reference-name C2
.../python -u -B research/vm_bootstrap/sptm_dt_initialize_check.py --active-unknown --reference-name C3
```

The first two commands identify their frozen historical builds; use a new
reference name after C dependency changes. Each mode writes experiment intent,
raw inputs, immutable instruction receipts, original targets, C results and
differences to its own result directory. `--composed` and `--active-unknown`
skip the already-passed nine original unit cases.
