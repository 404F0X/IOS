# XNU cold entry on the retained SPTM recipient

Target: M4/T8132, iPadOS17.6.1; the21G93 KC is byte-equivalent to21G101
for the bound members. The actual produced GEXIT target is
`FFFFFE003BF48000`, corresponding to the linked `_start` at
`FFFFFE000A8C4000` and KC file offset`38C0000`.

`sptm_xnu_entry.c/.h` implement the entry and cold stack producers;
`sptm_xnu_slide.c/.h` implement the native slide function and its bounded
remaining-chain continuation. `sptm_xnu_collection.c/.h` implement its live
collection-adjust callee. `sptm_xnu_cold_return.c/.h` implement the four actual
MOVKs after the slide return, up to the unretired GENTER request.
The checkers continue each actor's actual saved PC, own mappings, mutable
RAM, signed stack, known-register tags and software CPU keys.

## Executed succession

| New scope | New semantic retirements | Ordered RAM accesses | Actual result |
| --- | ---: | ---: | --- |
| Entry prefix |10|0| Thread pointers cleared; cold branch; VBAR write pending |
| Original source VBAR |2|0| XNU exc.vbar=`FFFFFE0039647000`; ISB; SPSel pending |
| Cold stacks |11|0| Both stack banks produced; actual BL to`A8C8010` |
| Slide first block |28|20| Guard/header/slide derived; magic branch to`A8C8098` |
| Slide command/fixup scan |4564|672| Real empty-segment path to`A8C851C` |
| First signed fixup |66|11| PACIA1716; actual STR; endpoint`A8C849C` |
| Remaining fixups and callee setup |24852427|2520544| All chains completed; real BL to`A8C8880` |
| Collection address adjustment |115778|35391| Real RETAB to`A8C85CC` |
| Slide epilogue |16|15| Own stack/tags restored; real RETAB to`A8C4074` |
| FIXUPS_COMPLETE request |4|0| Actual MOVKs produce X16=15; unretired GENTER at`A8C4084` |
| Original-source GENTER |1|0| Own full frame enters`S+603F8`; five new CPU maintenance words |
| SPTM GPR-save prefix |32|23| Real entry603F8 to first SIMD save608F0 |
| SPTM SIMD/system save |19|15| Own D8..D15/SPSR/SP_EL0/ELR saved; real tail branch8EE70 |
| Request state/permission lookup |62|17| State5/event2 chooses next9; group0 mask0 takes8EBD0 refusal |
| Permission-refusal diagnostic |20|9| Actual BL8EC1C to94A64, LR8EC20; pending diagnostic retained |

The cold path produces SP_EL0=`FFFFFE003C288000` and
SP_EL1=`FFFFFE003C290000`. The initial unselected SP_EL1 carries an unknown
tag until the actual MOV SP producer; its initial value is never consumed.
X1/X2 are saved in X26/X27 and the BL produces LR=`FFFFFE003BF48074`.

The slide prefix executes PACIBSP with the same actor's current CPU key,
saves its registers on the produced IRQ stack, reads the mapped stack guard
and kernel segment vmaddr, and derives the collection header from the real
linked constant and computed slide. The new block performs3 reads,17 writes
and1 signing action. Original and C match the ordered VA/PA accesses,
known CPU values, mutable RAM, translation roots and keys.

The continued scan reads its own load commands, segment names, chained-fixup
metadata and first chain entry. After the empty-segment loop, it executes the
actual PACIA1716 at`A8C8454` and writes the signed pointer at`A8C8498`.
The final11 accesses are10 reads and1 write, with2679674 mutable bytes and
known-register mask`7FFBFFFF` matching. These initial saved scopes account
for4681 retirements. Their`A8C849C` endpoint is the parent of the completed
remaining-chain continuation below.

The first signed pointer changes from`FFFFFE0039DA8E98` to
`3191FE0039DA8E98` under modifier`FFFFFE0039048000`. The actual STR writes
VA`FFFFFE0039048000`, backed by this actor's PA`3005334000`.

## Remaining chain and saved-state execution

The first-store successor has passed25000,100000,100000 and100000 new-word
checkpoints, in that order, with each original/C actor consuming its own
previous RAM, CPU, keys and source state. The fourth endpoint is
`FFFFFE003BF4C4C4`. The subsequent`remaining-chain/full/chunk-*` scopes advance
in500000-word budgets; their own`checks.json` records each completed scope.
Forty-eight full blocks, an own473952-word pre-read capture, one corrected
load and53474 final words reach the actual callee. The new ordered accesses
total2520544. The516714 new writes contain516709 remaining pointer stores
and five final global/stack stores; adding the earlier first fixup gives
exactly516710 slots. Likewise451015 new pointer signatures plus the earlier
first signature give451016, matching the independent fixed-file inventory.

`sptm_xnu_fixup_chain_check.py` supports the slide, collection and cold-return
components. Bounded status6 records an instruction budget at the actual PC;
it is a continuation checkpoint. The original fixed slice still stops849C.
The slide epilogue restores known tags from its own original C prologue input;
values are read from its own live saved stack. Collection nested-frame tags
and cold-return MOVK halfword tags survive checkpoints in their own contexts.

Fixed-file inventory finds516710 slots in368 chains, all format8:451016
authenticated pointers (IA448778,DA2238) and65694 unauthenticated pointers.
The inventory executes zero CPU instructions. The live chain still executes
every original word and performs every corresponding C load/store/action.

The bulk runner observes actual PAC input/output and retains the complete
ordered fetch stream as gzip16-bit dictionary IDs. The cache stores bound
instruction bytes and their own PTE walks; writes overlapping cached code or
PTE slots invalidate it. Data values continue to come from each actor's Bus.
An instance-local indexed writer reconstructs complete row-start page groups,
preserving the old canonical overlays and unknown-backing errors. It passed
5341 full canonical write comparisons and the next100000 live-word checkpoint.

The collection callee's115778 words and slide epilogue's16 words both pass
original/C comparison and return normally. The four cold-return MOVKs reach
GENTER with X16=15. Including the initial4681 words, the continuous XNU path
before GENTER totals24972906 semantic retirements.

`sptm_xnu_genter_source.py` reconstructs each own pinned m1n1 handle from its
GEXIT/VBAR journal. The original handler consumes the full own frame and
SP_EL1; the checker records its result before projecting that actor's whole
frame and both SP banks. Both actors reach`FFFFFE00186E43F8` (`S+603F8`),
with one GENTER retirement and five new CPU maintenance words each. This
checks the shared original-source architecture provider. The new SPTM
consumer restores`current_SP_banks`; historical XNU`cold_SP_banks` remain
the previous phase's record.

`sptm_fixups_complete.c/.h` and `sptm_fixups_save_check.py` continue that
actual frame. The GPR-only API retains the first SIMD boundary; the additive
API accepts each own D8..D15 low64 bank with per-lane known bits. The input
case already declares its initial software SIMD bank. Each actor keeps its
whole own Q bank; historical Q0..Q3 opaque carriers differ across domains,
while the eight actually consumed D lanes and all resulting writes match.
The two guarded reads use original stored SPSR_GL1/ELR_GL1; SP_EL0 executes
on the retained CPU. The saved values are SPSR600003C8, SP_EL0
FFFFFE003C288000 and ELRFFFFFE003BF48088. The real dispatcher stack is
FFFFFE003E09FFF0 after the final pre-indexed STP.

`sptm_fixups_dispatch.c/.h` implement the bounded raw-bound state/event and
request-table route. The actual62-word successor reads state5, event2,
next-state9, signed state handler DEC7FE00186E421C and context1. It reads
the request-group permission at S+594F8 as zero and takes the refusal branch
at8EBD0. The selected request handler has not executed. The initialized
permission-table producer remains a live predecessor requirement; its zero
mask is preserved. Its20-word refusal successor reaches94A64 with X0=23h
and its actual diagnostic arguments. The133 new SPTM words pass original/C
state, ordered access, source and full mutable-RAM checks.

The missing registration writer is8EDA8 (A9000941, STP X1,X2,[X10]).
Its table index is domain*180h+group*18h; caller750F8 invokes8ED24 with
domain0, group0, decoder8EFC8 and permission2, publishing594F0/594F8.
The separate caller scope already executed that registration, but its
750DC..75D50 live connection precedes the current constructor/GEXIT ABI.
The next continuation must recover that predecessor on the same Bus.
The separate authenticated-handler C module is prepared
against16 raw words, with zero execution credit until this branch admits it.

Source reconstruction uses a separate own historical EL1t CPU; the current
SPTM EL1h frame is preserved. Prior MRS callbacks replay as source-only read
proofs, and no old guest or maintenance word executes. Journal snapshots
are deep copies for new receipts; the original aliased receipt stays readable.

Unicorn's raw SP_EL1 backing slot can lag translated MOV/STP updates while
EL1h selects SP_EL1. Checkpoints derive the selected bank from the actual
live SP, retain the unselected bank and save raw backend slots separately.
At8EE70 the actual SP is3E09FFF0 and raw SP_EL1 slot is3E0A0000, both with
the full FFFFFE00 prefix. The CPU is not assigned a new architectural value.

## Source and backend behavior

The VBAR adapter reconstructs each actor's original m1n1 source handle via
its own saved source calls and GEXIT journal. Prior guest instructions and
the five old CPU maintenance helpers execute zero times during reconstruction.
The original `guest_vbar` handler writes the XNU context's exc.vbar. With
SPRR enabled, this branch performs no HOST VBAR write or new maintenance.

Three backend faults were isolated and corrected in the continuation:

- Unicorn2.1.4 PSTATE API writes leave the decoded exception level stale.
  Writing back the CPU's own unchanged HCR value refreshes hflags. The
  receipt checks unchanged frame, PSTATE, roots and keys; this is backend
  synchronization and adds zero guest instructions or architecture inputs.
- Incrementally materializing each instruction can retain an old translated
  block containing the previous bytes. Each supported KC block is now bound
  and materialized from that actor's own mapped raw bytes before execution.
- The unaligned8-byte load at`A8C83E8` crosses a4KiB host API page inside a
  valid16KiB guest page. The Reader supplies`a4abe302fee41080`, but the old
  materializer maps only its first host page. Host`mem_write` raises
  `UC_ERR_WRITE_UNMAPPED` and the stopped CPU's destination becomes zero.
  Its saved before-read frame and unchanged Reader RAM preserve473952
  retired words; their C continuation passes without rerunning the original
  prefix. Mapping every host page touched by the already-known bytes fixes
  that LDR and the remaining chain. Raw failure and correction are retained.

CurrentEL's raw CP_REG API view returns0 even in the successful EL1 probe;
the actual MRS instruction reports4. The raw view is retained as diagnostic
data, with the distinction recorded in the probe.

Primary references:

- `xnu-xnu-10063.141.1/osfmk/arm64/sptm/start_sptm.s:69..148`.
- `xnu-xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c:217..275`.
- Fixed m1n1`1c6e5d8`, `src_hv_hv_sprr.c:1747..1754` and original GEXIT.
- [Unicorn2.1.4 PSTATE and CP_REG implementation](https://github.com/unicorn-engine/unicorn/blob/2.1.4/qemu/target/arm/unicorn_aarch64.c#L383).

## Checkpoints and remaining connection

Under`Q/sptm-boot-entry-targets/new-source-abi/positive/handoff/exit/xnu-entry/`:

- Root: original10-word prefix, raw-word bindings and original/C states.
- `vbar-source/`: source reconstruction, VBAR result and original SPSel fault.
- `vbar-source/cold-stacks/`: dual-bank producer, unchanged-HCR receipts,
  actual callee frame and preserved ADRP failure/preparation.
- `vbar-source/cold-stacks/slide-prefix-v2/`: passed native slide first block.
- `vbar-source/cold-stacks/slide-prefix-v2/fixup-scan/`: passed real load-command
  scan and its pending empty-segment successor.
- Its`first-store/` child: continued empty-segment path and first signed write.

`Q/sptm-xnu-spsel-probe/` preserves the isolated PSTATE and translated-block
experiments. Each successor consumes its own saved producer; old guest
prefixes are read proofs. The first slide checker failure remains under
`slide-prefix/`, alongside its corrected binding-regex successor.

The overall boot input boundary remains explicit: BootKC-entry/virt are
file-computed component parameters, and750DC..75D50 is a constructor ABI
connection. Continuous SPTM main still needs its runtime GPU region producer.
This XNU continuation advances the retained software execution domain;
native AP boot and complete hardware enforcement remain pending.
