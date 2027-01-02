# Actual main-caller layout entry

`sptm_boot_layout_from_main.py` continues the saved source21 explicit-community
post-CTRR caller on its own recipient Bus. S=`0xFFFFFFF027000000`.
The result is `PASS_SPTM_BOOT_LAYOUT_FROM_MAIN` at
`Q/sptm-boot-layout-from-main/C/checks.json`. Q is the parent-provided junction
to `G:/Hackergame/research/apple-research-results-20261212/sptm-boot-layout-from-main`.

The original executes **22 new words**: 15 words from88770 to89AD0, followed
by seven diagnostic words ending in `89AE8 BL94A44`. Its final status4 retains
the actual pending call and Frame. **7708 saved words** are reused after exact
entry CPU, every executed firmware word and every ordered read match. These
are the saved CTRR/post producer words; the old four-MiB layout fixture is
never executed or merged into this recipient.

## Actual first dependency

The caller has really produced two descriptors, AVAILABLE and PHYS_SLIDE,
and phase13 (`0xD`). `8879C LDAPR [A53F8]`, `887A0 MVN W8,W8`,
`887A4 TST X8,#3`, `887A8 B.NE89AD0` require both phase bits0 and1.
Bit1 is absent. The only new public memory access is the actual eight-byte
phase read, `0D00000000000000`. The diagnostic writes the real pointerCBD7
and required mask3 into its16 escaped stack bytes, then dispatches94A44 with
the original format pointerCBAA. These diagnostic stores and pending arguments
are saved in `diagnostic-target.json.gz`; C's reused data interface ends at
89AD0 before those diagnostic instructions.

The current `research/sptm_startup_memory/boot_layout.c:89` already implements
this exact low-two-bit check: `(flags & 3) != 3` returns stop89AD0. No C branch
fix is needed. The independent C run recomputes CTRR and post-CTRR directly
on the same raw cells, then passes its own computed four layout arguments
to `sptm_boot_layout_prefix`. Its one layout address/data read and semantic
stop match the original entry check. The PC-aware prefix's ordered public
accesses, architecture events/bank and **5223 applicable RAM bytes** match.
The layout API is an existing data algorithm; full CPU and per-PC layout
equivalence are outside its interface. The actual diagnostic continuation
is retained as original-only evidence.

## Earlier writers and next useful join

Phase bit1's real producer is DT initialization72924..729B8, called by
`73694 BL72924` after the488-byte BootArgs copy at73690. It reads the copied
DT address at582B8 and length at582C0, checks address overflow72944/72948,
loads the wrapper pointer from589A0, and publishes the address/length pair
through that pointer at72954. `72970 BL72440` then looks up the actual
`chosen/memory-map` path and writes its node pointer to586F8. After checking
the lookup result and nonzero node,72990 reads phase;72994/729A0 selects2
when bit1 is clear, or4 when bit1 is already set. **729A4 LDSETL** publishes
the selected bit, with729A8/729AC rejecting a duplicate selected phase.
The current source21 query fixture supplies an explicit memory-map query
wrapper and raw phase5; it has not executed this whole-root DT initializer.
Its current phase must remain13 after the actual post-CTRR bit3 writer.

This phase assertion precedes all workspace and pool reads. The later
workspace publishers remain precisely738CC (`59250=start+4000`) and738D8
(`59218=end`), in the existing `vm_sptm_boot_workspace_reference` producer.
They require the actual BootKC-rs property, copied virt/phys fields and raw
backing for the derived workspace clear. This new case adds none of those
completed fields, pages, root or metadata. The current output's two real
descriptors and phase13 stay intact at the diagnostic boundary.

## Reproduction and artifacts

Run in R using the existing WSL environment:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_layout_from_main.py
```

`experiment.json` precedes execution. `input.json.gz` contains the untouched
raw parent input plus scope annotations. `prefix-read-proof.json` and
`prefix-proven-target.json.gz` preserve the proof and recipient replay.
`entry-check-{input,target}.json.gz` and `diagnostic-{input,target}.json.gz`
preserve each original-only continuation Frame. `target.json.gz` resolves
the saved74F8C pending dispatch into the actual callee and retains the final
diagnostic pending call. `C/C-result.json.gz`, source snapshots, build log and
`C/checks.json` preserve the independent C computation and comparison.

The software function ABI uses an explicit community protection bank and
partial copied-BootArgs fields inherited from the existing parent case.
Root's actual-MMU main domain is a separate domain and is not joined here.
