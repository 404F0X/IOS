# CPU6 live-stack pmap bootstrap prefix

`pmap_bootstrap_pmap_entry.inc` resumes each actor's saved image-scan
endpoint at K+8141ACC. It executes the actual pmap prologue, calls the
existing structured lck_grp_init_flags/compact-ID implementation and
initializes kernel_pmap, stopping before BL8141BE0 to
`pmap_data_bootstrap@814CA24`. K=FFFFFE0000000000.

The algorithm follows public XNU10063.141.1
`osfmk/arm/pmap/pmap.c:2175..2265`; constants, PCs and accesses follow the
actual 21G93 binary. `pmap_initialize.md` documents the earlier independent
function ABI. This scope continues the retained CPU6 caller with its
already populated lock-ID table, root globals, stack and register origins.

The new check passed 280 original instructions, 139 ordered accesses,
11 PAuth actions and 458928 applicable RAM bytes, including 80 inherited
symbolic bytes. SP changes from 7E7E40 to 7E7DD0 through the real 70-byte
prologue frame, which remains live at the boundary.

| Produced state | Value |
| --- | --- |
| kernel_pmap | FFFFFE000AB81820 |
| Root VA / PA | FFFFFE0040048000 / 3000048000 |
| Page attributes | FFFFFE00079D85B0 |
| Lock group | FFFFFE000AB81948 |
| New compact ID / count | 263 / 264, previous count263 |
| RW flags | 42 |
| Original vstart retained in X19 | FFFFFE0042000000 |
| Signed outer LR retained on stack | FFDEFE0008151298 |

The current software Args+68 is zero. The original load therefore
publishes zero ASIDs and computes zero bitmap bytes; this stage preserves
the actual field rather than substituting another SPTM domain's result.
The complete guarded Args producer is still needed for native admission.

Outputs are under
`Q/pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection/pmap-entry`.
`pmap_bootstrap_pmap_entry_check.py` reuses its saved parent and passing
scope; no earlier guest scope is rerun. The next continuation must call
814CA24 on this same Bus and keep the current frame and Args provenance.
