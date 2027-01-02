Bounded GENTER and the guarded CPU-pointer publisher
==================================================

The accepted source checkpoint is already guarded EL1, with physical SPSel=1.
This matters: the pinned source's `hv_gxf_genter` takes its **already guarded**
branch and never calls `hv_sprr_switch_world`. No XNU-to-SPTM world change,
SP replacement, TTBR installation, or PAC-key replacement occurs in this case.

Primary source
--------------

The fixed m1n1 commit is `1c6e5d8914628250709350418546f6bdc426f8cd`.
The exact relevant excerpts are retained in `genter_sources.json`:

* [hv_sprr.c:1361](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1361)
  saves virtual PSTATE, the HVC exception's ELR and GENTER ESR into the SPTM
  exception bank; records the original guarded bit in ASPSR; switches worlds
  only from an unguarded source; selects the produced GXF_ENTER vector;
  masks DAIF, forces physical EL1H/SPSel=1, and updates effective PAC enables.
* [hv_sprr.c:64](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L64)
  virtualizes physical EL1H to EL2H. Here 0x60000085 becomes saved 0x60000089.
  The 4-byte HVC replacing GENTER has its following PC in exception ELR, so
  the stored return PC is the original 6b8b0, not the GENTER PC6b8ac.
* [hv_sprr.c:1336](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L1336)
  shows that XNU and SPTM both use mmu_el20; CL4 uses mmu_el10. Separate
  exception/SP banks must not be mistaken for separate XNU/SPTM key arrays.
* [hv_sprr.c:218](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.c#L218)
  computes effective PAC enable bits from SCTLR and APCTL. Its comment describes
  the emulator's approximation of Apple's additional key selection. Unknown
  M4 hardware key/world behavior is not inferred from that approximation.
* [hv_sprr.h:326](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/hv/hv_sprr.h#L326)
  supplies GENTER ESR=fe010000 and its immediate field. ASPSR_GUARDED is bit0
  in the same commit's cpu_regs.h.

Explicit component architecture ABI
-----------------------------------

`GenterArch.enter(pc,word)` consumes only the actual 00201420 at6b8ac. It
reads its target bytes through the same CompletionMemory and order domain,
validates the current selected world/SP bank, performs the exception/PSTATE
transition, publishes the new local fetch epoch, then resumes the unmodified
shared executor at the actual GXF_ENTER register's target6b838. No instruction
word is rewritten to a branch and the shared executor is unchanged.

The default absent architecture input stops at6b8ac with
NEED_EXPLICIT_GENTER_WORLD_MMU_PAC_CONTEXT, preserving all modeled state.
`lab_context` declares:

* the already guarded saved source and its existing SP_EL0/SP_EL1;
* independent SPTM and inactive XNU exception banks, whose otherwise unknown
  fields are explicit LAB zero samples; XNU's inactive SP samples are zero;
* a shared mmu_el20 reference to the accepted PA-backed component view;
* the previous explicit APIA/APIB configurations, opaque APDA/APDB/APGA slots;
* LAB SCTLR PAC-enable bits=c8002000, APCTL=0 and otherwise unlisted PSTATE
  bits zero. This is a software component sample, not a device register dump.

The source branch leaves MMU/storage/PAC keys and inactive XNU state intact.
Saved SPTM exception state becomes SPSR=60000089, ELR=B+6b8b0,
ESR=fe010000, ASPSR bit0=1. Live physical PSTATE becomes600003c5.
The actual source GPRs and SP are retained, including X0=CPU0 B+9c030.

The next original MSR at6b838 writes TPIDR_GL2 from that actual X0 operand.
This target write now supplies the selected CPU pointer used by subsequent
component consumers; its initial provenance still leads to the saved CPU
constructor/caller fixture. Four original MOVKs construct2020a52a302afae6.

The next instruction6b84c is MSR SPRR_PPERM_EL1,X0 while the previously
produced SPRR_CONFIG=fb has its kernel-permission lock bit set. It stops before
the write with NEED_GUARDED_LOCKED_SPRR_PERMISSION_WRITE_CONTEXT. The previous
register-storage interface did not specify guarded/locked M4 write effects;
no success, fault or lock bypass is invented here.

New evidence
------------

`runs/sptm-genter/20261210T104738.551659Z/checks.json`: PASS. Only six new
instructions executed: GENTER, the real TPIDR_GL2 writer and four MOVKs.
The full20-word original set includes the complete guarded entry through RET
and the GENTER site; the unexecuted suffix remains bound to original bytes.

The original-word oracle independently walks physical page tables, maps
Unicorn pages onto one physical buffer and a distinct LAB stack, decodes the
actual GENTER/MSR words with a separately written architecture model, and
executes the MOVKs as target instructions. It does not use the executor's
region translation callback or GENTER helper. Independent readable C matches
the full ordinary Frame, both exception banks, physical PSTATE, effective PAC
mask and TPIDR_GL2. Source MMU view/keys, finite inventory, physical storage and
LAB stack remain unchanged. Default missing-input preservation also passes.

`continued.json/.physical.bin/.stack.bin` preserve the PA-backed format;
original prologue receipts are carried forward as files, not RAM overlays.
`genter_check.restore(args,expected_pc=B+0x6b84c)` restores that checkpoint.
The accepted45-instruction control path and preceding allocations/returns
were not replayed. Real boot remains at890b0 missing loader attributes;
the original TTBR publication block remains unexecuted.
