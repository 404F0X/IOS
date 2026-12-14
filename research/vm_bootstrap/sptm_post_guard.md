# Physical-main continuation after guarded entry

`sptm_post_guard_check.py` resumes each actor's saved CPU at image+74FA4.
The parent is the passed
`post-layout-sprr/source/gxf-setup/source/guarded-entry` checkpoint below
`Q/sptm-entry-slot-cpu/j717ap-cpus/reservation/permissions/serial-cpu/cpu-init/stacks/all-stacks`.
All 559 finite C instruction cases are bound against this input's firmware
through its own LoaderBacking plan before the new scope executes.

| New case | Retired original words | Ordered accesses | Architecture attempts | Stop |
| --- | ---: | ---: | ---: | --- |
| strict | 8 | 4 | 2 | 75318, missing AGTCNTRDIR_EL1 writer |
| source | 20 | 5 | 9 | 7534C, original DSB NSHnXS rejected by retained Unicorn CPU |

Both original/C comparisons pass on all 2,130,714 mutable bytes, ordered
VA/PA/path accesses, keys/roots, architecture events and known GPR/SP/NZCV.
SIMD is inherited unchanged. Final SP is FFFFFE001873FEE0, known mask
7FF80303, PSTATE600003C4 (EL1t). The new PACIBSP executes on each owned CPU.
The checker also implements AUTIBSP action18 as an LR-producing instruction;
it has not reached that suffix and does not treat it as RETAB.

The source case writes3 to each independently exposed AGTCNTRDIR shadow on
its own reconstructed m1n1 handle. ISB75320, DSB ISH75324, MRS TTBR0_EL1
75328, ISB75344 and TLBI VMALLE1 at75348 execute as original instructions
on each retained CPU. Actual TTBR0 is30086AC000 and equals the prospective
root read at75330, so75340's TTBR write is skipped. At7534C, wordD503363F,
Unicorn returns UC_ERR_EXCEPTION. The public CPU frame and roots remain at
that instruction; both actors retain this precise status3 ISA boundary.

`sptm_post_guard_domain.Provider` first reconstructs the existing source and
host journals. It invokes the original GENTER source with the saved exception
frame through the host directly, then replays only the three saved guarded
vendor writes. Source, host and Backend state match the parent; no earlier
guest maintenance is reexecuted and today's CPU is never replaced by an old
GENTER frame.

The omitted protection-range history is recovered separately for each actor:

- Original: `Q/sptm-entry-slot-copy/layout/layout-target.json.gz`.
- C: `Q/sptm-entry-slot-copy/layout/C-v1/C.json.gz`, following `continuation`
  to scope `same-main-arm-io-ctrr`.

All twelve original766C0..76718 masked writes execute on the borrowed handle,
each followed by a source read matching that actor's stored readback. All38
EL1/EL12/ACC range values match its architecture_bank.range_state. This replay
occurs after guarded-source reconstruction; its order difference is recorded
and its disjointness is checked against unchanged nonrange source/host state.
No completed range field is assigned. The handle-free range state, producer
operands/readbacks and both journal paths persist in the new snapshot's
`architecture.source_protection`, so later recipients retain the provenance.

New results are cached under the parent checkpoint's
`post-guard/{strict,source}/{input.json.gz,target.json.gz,C-v1/C.json.gz}`;
each `C-v1/checks.json` records the successful comparison. The C/H remain
the previously delivered implementation. Run only these new scopes with:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/vm_bootstrap/sptm_post_guard_check.py
```

## Resume at 7534C

`sptm_post_guard_nxs_check.py --enable-nxs` resumes the saved pre-instruction
frame. Each actor carries the four saved-slot known bits from its own caller
and reads values from its own stack. The default leaves the instruction pending.
In the explicit single-PE, synchronous Normal RAM model, the backend checks all
756 mutable blocks against CPU and Reader, verifies the prior VMALLE1 event
and executes a separate ordinary DSB NSH helper at 6B7C4 on that actor's CPU.
It models completion of the original D503363F under FEAT_XS with all outstanding
counts zero. The model relies on the software domain, including the absence of
DMA and asynchronous observers. The helper runs on the restored CPU. Native
completion and the M4's outstanding transactions remain unknown.

The two new main words finish at 75354 before MSR TPIDR_EL2. The original and
C checkpoints agree on three architecture attempts, zero data accesses and
2,130,714 mutable bytes. See `post-guard/source/nxs-continuation/C-v1/checks.json`.
Arm ARM M.d sections B2.6.9 and D8.17.8 are preserved in `Q/sptm-nxs-reference`.

## From TPIDR to CPU.started

`sptm_post_guard_controls_check.py` reads the nXS checkpoint. At 75354
the original MSR publishes X0 to the retained thread-pointer store and to
the pinned TPIDR_EL1 remap. The GXF status handler selects the guarded path.
Three TPIDR_GL2 reads use SCXTNUM_EL1 written at 6B838. The MRS at 753A0
retires with XZR as destination. The first checkpoint ends before the
ACC_CTRR_C_CTL_EL2 read at 75634 after 105 words, 18 accesses and 9 attempts.

`--source-controls` resumes there using the existing m1n1 software CPU.
Its six ACC controls originate in `src/hv/hv_sprr.c`'s `sprr_init_cpu`.
The twelve address reads use the earlier main's masked range writes.
The shared register implementation supplies both actors. Original
instructions and the C implementation independently consume the results.
Each actor keeps its original host pointers in the capture. Comparisons
use offsets within its own allocation for the aliased slots.

The next 149 words execute 19 accesses and 46 actions, including 12 CTXR
control writes and two further nXS completions. AUTIBSP restores the return
address. GXF_ENTER becomes S+603F8, VBAR_GL1 becomes S+64000 and GXF_CONFIG
becomes 0x2D. The byte store at 74FB4 publishes CPU.started=1. Both actors
agree on 2,130,714 mutable bytes and finish before 74FB8.
Outputs live in `Q/sptm-entry-slot-cpu/post-guard-controls/{before-controls,source}`.
