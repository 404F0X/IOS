# SPTM main phase and BootArgs copy

`sptm_main_bootargs.c` implements the structured caller at linked73670 through
the real BL73694 to72924, including the actual forward vector memmove at6BB30.
The image base is derived from the supplied entry. Profile8 uses the same
independently produced ten standard PAuth keys and real CPU page tables as the
MMU/full438 predecessor. PACIBSP signs LR; RETAB authenticates the return.
Their action17/action19 callbacks execute the original instructions on the live
independent C CPU. LDSETL7367C publishes phase bit1 as ordered single-PE Normal
RAM read/write beats.

## Saved new experiments

Evidence root: `Q/sptm-main-bootargs` (the existing junction to G storage).

* `target.json.gz`, `C-partial-v1/C.json.gz`, and `checks.json`: PASS. The real
  unchanged32-byte BootArgs source retires28 new words and stops at actualVA
  `FFFFFE00186EFBD0` (linked6BBD0), reading missing PA `300FFFC020`, width8.
  Phase1 is already published; no BootArgs destination store has retired.
  Nine ordered8-byte accesses and69,268 mutable physical bytes match C.
  The first25 words were preserved after an API unmapped-page failure in
  `MMU-main-Unicorn-failure.json.gz`; the corrected physical page mapping
  resumed its own checkpoint and executed only3 further words. Reader bounds
  still reject every unknown byte. The failed LDNP's successful read beats are
  retained, while its architectural comparison uses `strict_before_frame`.
* `full-source/input.json.gz` declares a complete software revision2/version0
  caller, layout, and424-byte raw trailer. The pinned original m1n1 whole
  BootArgs writer publishes736 bytes to PA `300FFFC000`; its independent C
  implementation reconstructs those bytes from the same caller/layout. The
  trailer is an explicit caller input because the SPTM copy size is1160 bytes,
  larger than the public revision2 wire structure. Software top is RAM end;
  the DT address and size come from the loader prefix's declared reservation.
  This case reaches the real DT initializer call without reading the tree.
* `full-source/target.json.gz`, `full-source/C-full-v1/C.json.gz`, and
  `full-source/checks.json`: PASS. The original reuses the28 retired words by
  complete read proof, restarts the unretired LDNP, and executes217 new words.
  Total scope245 words,298 ordered8-byte accesses,71,556 mutable physical bytes.
  Memmove performs1184 store bytes over1160 distinct destination bytes, using
  its real overlapping head/tail vector stores. The caller then retires
  BL73694 and stops pending at actualVA `FFFFFE00186F6924` (linked72924), with
  X0=`FFFFFE00186DC258`, LR=`FFFFFE00186F7698`, argument mask1.

Both comparisons include all mutable physical overlays, ordered logical/physical
accesses and produced-root walk paths, all32 SIMD registers, defined GPRs,
SP/PC/NZCV, exact strict/pending fields, and genuine PAuth events. Ancestor
stack bytes remain in the RAM comparison. The known unused volatile GPRs6/7/18
remain outside the defined mask. No target Frame, completed source wire, keys,
or RAM enters C: source writer → seed → tables → control → PAuth → MMU →
full438 fixups → phase/copy are independently recomputed on C's own live Bus.

`prefix-read-proof.json` and `full438-read-proof.json` preserve the unchanged
24,945+7,289 ancestor words without guest reruns. `28-word-read-proof.json`
proves the full-source extension changes no retired copy-prefix read. Unique
new guest execution across these two cases is245 words.

## Reuse API

Header `sptm_main_bootargs.h` exports `vm_sptm_main_bootargs_reference` and its
complete Result. Supply actual entry73670, caller GPRs,64 little-endian SIMD
lanes, SP, and NZCV nibble. It uses the existing main frame; it allocates no
additional stack. Normal memmove is the nonoverlapping forward64..4095-byte
path; other paths stop at their actual branch destination. Phase diagnostic
and DT initializer remain real pending boundaries.

Checker exports `Result`, `bind(c)`, `fixture()`, `full_fixture()`,
`replay_prefix(c,out)`, `complete_source(c,out,original_side)`, `build(out)`,
and `reference(lib,c,stages,out,continuation=None,domain_type=fixups.Domain)`.
`bind` binds physical loader bytes at their actual high VA, including the
memmove veneer. `reference` invokes the existing live fixups continuation;
the optional next continuation receives the existing live reader/domain and
`bootargs_bus`, `bootargs_result`, `bootargs_callbacks`, `bootargs_accesses`,
and `bootargs_strict` before the ancestor closes the Bus. The real pending
Result already contains the retired BL's LR and DT argument.

Commands (run in R using the established WSL venv):

```
python -u -B research/vm_bootstrap/sptm_main_bootargs_check.py
python -u -B research/vm_bootstrap/sptm_main_bootargs_check.py --full-source --reference-name C-full-v1
```

The checks compile C with `-Wall -Wextra -Werror`; cached targets and C results
are reused. Changed C needs a new reference-name, preserving earlier evidence.
The native complete caller/DT remain missing. The later source-handoff scope
uses only bytes actually retired by each source publisher. Fixed m1n1 also
supports revision3=0x480 bytes. The final8B at+480 is an SPTM debug-record
pointer, read at cold-entry6B01C when the entire first64-bit word is signedGE3;
nonzero initializes the buffer and publishes6A020. See sptm_entry_seed.md.
Appending424B to the software revision2 input above does not convert its
command-line/flags geometry into revision3 or recover the native pointer.
