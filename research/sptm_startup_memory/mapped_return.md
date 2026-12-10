Preserved88770 frame, real return and GXF boundary
================================================

The previous overwritten-frame diagnosis is corrected: all twelve original
88770 save slots are intact. The staged CPU path inherited a different SP.

Original producer evidence
--------------------------

`runs/sptm-boot-layout/20261210T084833.120457Z/`
`layout-metadata-root-producer-entry.json` records actual88770 entry:
SP=`B+3dff30`, x30=`B+74f90`. The preceding original74f8c BL88770 produces
that return address; its original-word caller case was already accepted.

Original88770 PACIBSP signs that pointer with entry SP.88774 subtracts b0,
so the real enclosing frame SP is `B+3dfe80`. Actual88778..8878c save twelve
registers in `B+3dfed0..B+3dff30`;8878c's signed LR receipt is
e6c6fff027074f90 at `B+3dff28`. Every saved byte remains identical in the
new PA-backed checkpoint's independent LAB stack.

The missing-property diagnostic descended an additional70 bytes:
7285c SUB SP,SP,#50 and94a48 SUB SP,SP,#20. Its terminal947d4 state has
SP=`B+3dfe10`. Later staged constructor/CPU calls returned to that staged SP;
the new65-allocation body also used it. The first wrong tail read is actual
89a70 LDP at `B+3dfeb0/B+3dfeb8`, yielding x29=61 and x30=60. The correct
original88770 pair is at `B+3dff20/B+3dff28`. The wrong final SP was
`B+3dfec0`; it did not identify the original frame's save area.

`frame-evidence.json` records the12 original write receipts, byte-for-byte
preservation, both first-load addresses and the diagnostic depth. The original
save area has no write conflict. These receipts are read from saved artifacts;
neither old layout execution nor65 allocations/maintenance operations rerun.

Explicit component frame handoff
-------------------------------

`MappedReturnArch.admit_produced_frame(proof)` defaults to a strict missing-ABI
stop. Its complete proof binds the actual source entry, entry SP/LR, frame SP,
all12 original store receipts and the wrong-read evidence. It verifies current
stack bytes directly and authenticates the already stored signed LR against
the existing explicit LAB APIB key and original entry SP.

The handoff changes only component Frame PC/SP and the selected SP bank:
PC=89a70, SP=`B+3dfe80`. It restores the existing88770 PAC signer context.
It supplies no FP/LR register value, writes no stack or physical byte, and does
not execute or re-sign the prologue. This admission is explicitly recorded as
a component event with no target instruction PC; it is not presented as a
firmware SP-changing instruction.

The real89a70..89a8c tail then loads all saved registers, adds b0 to SP and
executes authenticated RETAB to74f90. Actual74f90 BL6b7ac writes LR74f94.
The first four real MOVK instructions produce x0=1. The next actual instruction
is6b7bc MSR S3_6_C15_C1_0,X0 (d51ef100). Its hardware service is absent, so
the original-PC stop is NEED_EXPLICIT_GXF_CONTROL_WRITE_SERVICE, value1.
No GXF write, VMALLE1 or subsequent hardware operation completes in this case.
The complete35-word6b7ac..6b834 function and the real74f90 call word are bound
to the source firmware in mapped_return_words.py.

New result and continuation
---------------------------

`runs/sptm-mapped-return/20261210T102337.233365Z/checks.json` is PASS.
Exactly13 target instructions execute:8 epilogue words, one caller BL and four
MOVK words. The original-word oracle independently maps live page tables onto
shared physical pages and uses a separate LAB stack. Complete integer/SIMD
Frame, physical bytes, stack bytes and ordered reads match. Independent readable
C loads/authenticates the actual saved pointer and matches complete Frame and
ordered reads. All physical and stack bytes are unchanged, retaining every new
CPU field,65 allocations and65 maintenance results.

`continued.json`, `continued.physical.bin` and `continued.stack.bin` preserve
the PA-backed checkpoint format. Final SP=`B+3dff30`; the authenticated branch
was74f90; current PC=6b7bc and x0=1. The underlying real-boot boundary remains
890b0 missing SPTM-ro, with89384..893c8 TTBR operations unexecuted. The explicit
regional component ABI, independent LAB stack and cold-cache ABI remain present.

For a later private consumer, mapped_return_check.restore(args,
expected_pc=B+0x6b7bc) reconstructs the same PA backing, storage, Frame, finite
inventory, pipeline and world. It executes no old CPU/layout target path.
