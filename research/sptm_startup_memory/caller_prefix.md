# Source-backed caller entry and X20 production

Accepted new case:
`P/runs/sptm-caller-prefix-20261210T200216.235139Z/continued.json` and
`checks.json` (PASS). Baseline tail/post-counter checkpoints are retained.

The actual full caller entry is73638. Its PAC prologue allocatesd0 bytes
and saves caller registers. BootArgs arrive inX0;73690 copies488 bytes to
58258 and73694 publishes the DT wrapper. Before736f8,751f0 consumes the
loader's random-seed and boot-nonce resources. At736f8, the actual instruction
`ADRP X20,B+58000` produces the page base later used at74fbc to load589a0.
The earlier standalone88770 component had never executed this caller writer;
its callee-saved X20 therefore still held11110014.

The changed explicit LAB entry does the following on one restored Frame/Bus:

1. Enter736f8 and execute its original ADRP. X20 becomesB+58000; all other
   registers, physical bytes and stack bytes retain their input values.
2. Stage the next component at74fa4, before the real MOV X0,X19 / BL75300.
   The original75300 prologue now saves the target-produced X20 through
   STP75308, then its epilogue restores it. BL/PACIBSP/STP/AUTIBSP generate,
   save and authenticate the real return pointer for this invocation.
3. Continue through actual74fac/768b4 and74fbc into89ed8 and its existing
   allocator/page-table/metadata producers, until the real I/O-range check
   selects the overlap diagnostic and reaches947d4.

Only function-invocation protocol cursors/logs are renewed. Existing
architectural control slots and their values are retained. The discarded
MIDR=0 read is explicitly a new LAB sample under the inherited bounded
counter ABI. No saved X20, LR, FP or stack slot is installed by the host.

This is a discontiguous component ABI:736fc..74fa0 is explicitly omitted,
and the full73638 constructor and its loader resources remain unjoined.
The liveX19 CPU, X21 BootArgs, X22 Args, X28 flags pointer and independent
stack are inherited from the accepted component checkpoint. The original
boot still stops890b0 before its loader/TTBR block. No native M4 effects
are inferred from the pinned emulator register-storage contracts.

The first changed production needed only one new ADRP plus the necessary
new75300 invocation and its callers. It initially reached8acbc, whose short
selected diagnostic was absent from the old word map. The saved state then
executed the complete seven-word8acbc..8acd4 diagnostic block and its real
94a84 wrapper; earlier producers were not repeated. The new word map now
contains that whole block, so future new production proceeds directly.

The single successful original-word comparison covers one prefix word and
122762 integrated instructions. Its first attempt stopped early on two
missing named reads in the oracle's full75300 interface; those read PCs
were added to the independent named-bank projection, and only the raw
comparison was repeated. The producer chain was not rerun. Independent
physical-page mappings and ordinary target words agree on full Frame,
physical bytes, stack bytes, register banks and maintenance operands.
A readable C predicate independently identifies the same failing range.
The final checkpoint's real pending PAC signers and separate stack restore
with zero target instructions. Physical storage is a sparse overlay on the
existing relative base reference; only one64KiB stack is stored anew.

The next real resource boundary is the current runtime DT's
`/defaults/pmap-io-ranges` row1: address800000000, length200000000. It overlaps
the explicitly declared LAB managed RAM800000000..800400000. Actual
8a0bc..8a0c4 selects8acbc; the diagnostic format atc6de is
`%s: %u addr 0x%llx length 0x%llx overlaps managed physical memory`.
The range/template and managed physical bounds are retained. Continuing
requires the actual runtime-loader treatment of this property or a sourced
physical-memory ABI consistent with it.

Commands (new producer and new comparison only):

```text
python -B -m research.sptm_startup_memory.caller_prefix_check --artifact-root P --out NEW
python -B -m research.sptm_startup_memory.caller_prefix_verify --artifact-root P --checkpoint NEW/continued.json
```

`caller_prefix_check.restore(args)` restores the final checkpoint. The
historical `caller_prefix_continue` utility was used solely to finish the
newly added diagnostic from the preserved8acbc intermediate state.
