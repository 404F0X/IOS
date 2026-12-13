# Actual post-CTRR caller enters layout

`sptm_post_layout_state.c` composes the recovered post-CTRR body and
layout entry on one Bus. `74F8C BL88770` retains the actual SP, LR and
callee-preserved caller registers. The descriptor/query closures leave
volatile registers unknown; the caller's own assignments define the four
layout arguments, X4, X8, X19, X22, X23 and LR. Layout's real prologue
signs the actual74F90 return address and saves this caller state.

The new API accepts a known-mask state, so existing same-main CTRR can
pass its own state without redeclaring an ABI frame. On a partial helper
stop no unavailable child CPU state is claimed. The result distinguishes
post, entered-layout and completed-entry stages. Existing exports stay
unchanged.

Two explicit software post-entry inputs are retained under
`Q/sptm-post-layout-state`:

- Root scope reuses the298-word phase5 post target by full ordered-read,
  fetch, VA/PA, input/key and RAM proof;15 new instructions enter layout,
  save its real frame, then reach89AD0 because phase13 lacks bit1. The
  underlying entry API supplies no partial CPU state at that boundary.
- `phase-seven/C-v1/checks.json` passes476 new words (298 post +178 layout),
 166 accesses,88461B full mutable RAM,15 PAuth events, and every known
  GPR/SP/NZCV. Actual SIMD remains preserved. The two actual descriptors
  and phase transitions continue into layout; the real88770 frame is
  active at88A78, with no pending helper.

Each C path starts from its own raw ancestor and independently recomputes
post descriptor/query/phase products. No helper output, signed LR, CPU
frame or RAM is imported from the original. The positive case changes
raw phase before execution; it never repairs the rejected checkpoint.

Default command in the established WSL repository:

```text
python -u -B research/vm_bootstrap/sptm_post_layout_state_check.py
```

The entry is still an explicit74EFC software component ABI. Copied BootArgs
fields remain its raw input. Source top→BootArgs writer→main copy and the
upstream CTRR caller must be connected before claiming the complete main
lineage. Metadata workspace and physical pools begin after88A78.
