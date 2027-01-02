# Actual main randseed header after DT initialization

`sptm_main_seed_header.c` implements the actual caller73698..736C8. ADR/MOV
instructions define its own arguments, the checked veneer6DC30 calls the same
target memmove engine used by the BootArgs copy, and eight literal bytes
`randseed` are written at image-base+A5084. The caller then supplies
`random-seed`, capacity64 and destinationA508C to the real751F0 function.
That call remains pending in this component.

The shared `vm_sptm_memmove_at_reference` API is exported from
`sptm_main_bootargs.h`. It implements the existing forward vector body and the
new scalar6BCD8..6BD00 path, including actual load/store ordering, postindexed
register updates, NZCV and genuine PACIBSP/action17 and RETAB/action19.
The explicit base supports direct6BB30 and veneers6DC28/6DC30. Unsupported
reverse/large paths and checked-copy diagnostics retain their actual PCs.
The existing BootArgs caller uses this same engine without a second copy.

## Same-recipient result

`Q/sptm-main-seed-header/checks.json`: **PASS_SAME_MMU_POST_DT_SEED_HEADER**.
The original executes35 new words, reads one8-byte literal and writes one8-byte
header, authenticates its return, then stops at actualVAFFFFFE00186F91F0
(linked751F0). All ordered VA/PA accesses and their produced-root walk paths,
two PAuth events and72,204 mutable physical bytes, including all existing
helper stacks, match the independently recomputed C recipient.

The original reuses33,418 ancestor words by complete ordered-read proof:
24,945 physical/MMU prefix +7,289 full438 fixups +245 phase/BootArgs copy
+939 DT initialization. `DT939-read-proof.json` includes every private-stack
access and proves its final physical overlays. No old guest prefix executes.
The C path recomputes each source writer and predecessor on its own live Bus.

## CPU validity across the opaque DT API

The preceding DT API exposes its return value, authenticated signed-LR state,
verified X19..29/SP preservation, complete RAM and PAuth actions. Volatile
registers and SIMD values remain unknown at that boundary. This checker supplies
diagnostic poison in unknown C inputs and gives those inputs no validity bits.
`register-definition-proof.json` checks the actual new instruction read/write
sets: no unknown GPR, incoming NZCV or SIMD input is consumed. Definition writes
produce the new valid set before use. The result compares that set, SP/PC and
the newly defined NZCV; it makes no SIMD-state claim.

The parent is the explicitly declared recursive no-template software tree.
The separate source21+IPSW-template experiment preserves its real template-length
diagnostic. Native resolved ADT, complete native BootArgs and hardware state
remain upstream dependencies. Random seed contents are not supplied here.

```text
.../python -u -B research/vm_bootstrap/sptm_main_seed_header_check.py
```

Targets precede C execution; frozen source snapshots and results are under
the Q junction to G storage. Changed C requires a new `--reference-name`.
