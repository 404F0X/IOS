# Pending MDSCR source: complete target writer census

`60b14` is in the **SPTM** image, base `fffffff027000000`; TXM has base
`fffffff017000000`. The current Frame is saving SPTM's outgoing environment
before TXM execution. Its real `MRS X9,MDSCR_EL1` needs the current CPU's
active register value, then `60b18` stores it at that same CPU's `+968`.

Read-only executable-segment census finds **five reads and nine writes in
SPTM; zero in TXM**. Exact words and surrounding instructions are saved in
`Q/txm-mdscr-producer/source-dependencies.json`.

| SPTM PC | True input / output |
|---|---|
|6b77c → 6b784|read incoming MDSCR, OR bit12, write back; other incoming bits survive|
|60090 → 60094 → 6009c|read incoming MDSCR, save CPU+968, then write constant1000|
|60b14 → 60b18 → 60b20|current read, save CPU+968, then write constant1000|
|60978 → 6097c|restore CPU+968 using current TPIDR_GL2-derived CPU|
|610d4 → 610d8|restore the same CPU+968 slot|
|619d8 → 619dc|FE path restores the same CPU+968 slot|
|61dd8 → 61ddc|another return path restores the same CPU+968 slot|
|8f26c → 8f270|save incoming MDSCR to context+7f0|
|8f6c8 → 8f6cc|save incoming MDSCR to context+5c0|
|8f6d0..8f6dc|restore context+7f0 after clearing bits13/15|
|8f784..8f790|restore context+5c0 after clearing bits13/15|

The two constant1000 writes follow mandatory saves of the original value.
The four CPU-slot restores depend on a prior genuine save. Both context-object
restores depend on earlier reads of the incoming CPU register. Thus none
supplies an independent initial value for the current pending save. The earlier
6b784 writer likewise preserves unknown incoming bits.

## GENTER source and same-domain identity

Fixed community source is
`P/runs/txm-exception-entry-source/hv_sprr.c`:

- Lines113-115: `hv_sprr_mdscr()` returns `hv_sprr_this()->mmu->mdscr`, routing
  the emulated register through the current CPU's active MMU context.
- Lines1336-1356: XNU/SPTM select `mmu_el20`; CL4 selects `mmu_el10`.
- Lines1361-1387: GENTER saves exception state and only switches worlds for an
  unguarded source. The retained component is already guarded and keeps its
  MMU context. GENTER does not generate an MDSCR value.

These are the pinned virtualizer's semantics. Its software initialization is
not a captured M4 entry register or a producer on the retained startup Bus.
The current `genter_state.mmu_el20` contains sampled APCTL/SCTLR/PAC context;
`sptm_bank_source.py` already excludes those samples and the absent MDSCR from
its available-source API. The 23-instruction result is reused unchanged.

## Exact continuation boundary

The retained checkpoint remains
`P/runs/txm-exception-entry-startup-pre-txm-20261210/continued.json`, restored
by `startup_pre_txm.restore(args)` at **SPTM+60b14**. Resume requires an MDSCR
source bound to its current Bus, CPU pointer, active MMU/domain and preceding
register history. The incoming value at **6b77c** is the earlier unresolved
CPU input; it can drive the real OR/write sequence once sourced.

After that dependency is genuinely available, `60b14/18` can save it, `60b20`
can write1000, and the already produced AGT value can be saved. The next missing
register is **APCTL at60b34**, then SCTLR at60b44. The ERET/actual TXM entry
still needs its independently pending context and entry publisher.

`mdscr_producer.py` is a read-only static inventory tool. This task executes
zero target instructions and changes no checkpoint, register bank or RAM.
