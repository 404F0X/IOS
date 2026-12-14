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

| New scope | New KC retirements | Ordered RAM accesses | Actual result |
| --- | ---: | ---: | --- |
| Entry prefix |10|0| Thread pointers cleared; cold branch; VBAR write pending |
| Original source VBAR |2|0| XNU exc.vbar=`FFFFFE0039647000`; ISB; SPSel pending |
| Cold stacks |11|0| Both stack banks produced; actual BL to`A8C8010` |
| Slide first block |28|20| Guard/header/slide derived; magic branch to`A8C8098` |
| Slide command/fixup scan |4564|672| Real empty-segment path to`A8C851C` |
| First signed fixup |66|11| PACIA1716; actual STR; endpoint`A8C849C` |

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
known-register mask`7FFBFFFF` matching. New KC retirements across these
successive saved scopes total4681. The slice endpoint at`A8C849C` leaves
the next chain read and remaining fixups pending.

The first signed pointer changes from`FFFFFE0039DA8E98` to
`3191FE0039DA8E98` under modifier`FFFFFE0039048000`. The actual STR writes
VA`FFFFFE0039048000`, backed by this actor's PA`3005334000`.

## Remaining chain and saved-state execution

The first-store successor has passed25000,100000,100000 and100000 new-word
checkpoints, in that order, with each original/C actor consuming its own
previous RAM, CPU, keys and source state. The fourth endpoint is
`FFFFFE003BF4C4C4`. The subsequent`remaining-chain/full/chunk-*` scopes advance
in500000-word budgets; their own`checks.json` records each completed scope.
The full run stops at the actual callee, return or strict missing dependency.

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

The collection and cold-return C implementations are compiled and raw-word
bound. Their live execution follows the full fixup chain's actual return.

## Source and backend behavior

The VBAR adapter reconstructs each actor's original m1n1 source handle via
its own saved source calls and GEXIT journal. Prior guest instructions and
the five old CPU maintenance helpers execute zero times during reconstruction.
The original `guest_vbar` handler writes the XNU context's exc.vbar. With
SPRR enabled, this branch performs no HOST VBAR write or new maintenance.

Two backend faults were isolated and corrected in the continuation:

- Unicorn2.1.4 PSTATE API writes leave the decoded exception level stale.
  Writing back the CPU's own unchanged HCR value refreshes hflags. The
  receipt checks unchanged frame, PSTATE, roots and keys; this is backend
  synchronization and adds zero guest instructions or architecture inputs.
- Incrementally materializing each instruction can retain an old translated
  block containing the previous bytes. Each supported KC block is now bound
  and materialized from that actor's own mapped raw bytes before execution.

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
