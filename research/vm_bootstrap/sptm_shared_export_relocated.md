# Source-owned layout exports its shared metadata

`Q/sptm-shared-export-relocated/C-v2/checks.json` is
`PASS_SOURCE_LAYOUT_SHARED_EXPORT`. The actual `76024..760EC` suffix
executes 51 new SPTM instructions after the passed 65,508-word source/layout
inventory. Independent C recomputes its own source publication, two actual
descriptor producers, workspace, metadata and root inventory before
executing the new state API. Its 34 additional accesses, complete 874,193B
mutable RAM and known CPU state match the original.

`vm_sptm_shared_export_state_at_reference(bus, base, entry, input, profile,
result, state)` accepts the live `sptm_boot_allocate_state`. It preserves
the actual X8 destination and X19/X20 source bases, tracks X9/X10/X11,
retains byte/u32/u64 widths and paired-store beat order, and publishes
the exact first failing read/write PC. The algorithm follows
`research/sptm_startup_memory/shared_export.c`; the binding reads the
actual target bytes through the current firmware loader. No child service
or architectural action is required by this suffix.

The suffix's actual object is `base+A5018`; X8 is its `+58` pointer.

| Complete Args offset | Actual writer | This recipient's product |
|---|---|---|
| D0 | 76050 | Version 3 |
| E8/F0 | 76074 | Own dense physical interval `[3000000000,3010000000)` |
| 108 | 76098 | Own root PA `30086A8000` |
| 110 | 76098 | Own dense VA `FFFFFE0019080000`, PA `3009080000` |

Args+110 points at the same already cleared and kind-marked 16B rows; it
does not allocate another table or copy rows. This is the subobject consumed
by XNU `libsptm_init` at complete Args+D0; the existing
`libsptm_initialize.md` records that AP ABI and its destination globals.

The controller dispatches an explicit suffix ABI from its own `88F14`
inventory state, assigning only the three documented address registers
and PC. It preserves its own SP, stack and remaining CPU/RAM. The original
checkpoint belongs to the identical raw source/layout fixture, and is used
only on the original side. C receives no original RAM/frame/producer state.
The new additive `source_layout.reference(..., continuation=None)` freezes
its existing snapshot before passing its own live recipient to the suffix;
the default preserves the previously tested behavior.

The scope stops before `760F0 CNTVCTSS_EL0`, with the constructor frame
still active. Full `75E14`, later table aliases and the AP world/MMU
transition remain to connect. This retains `actual_same_main=false` and
`native_boot_admission=false`.

Run in the existing WSL environment:

```text
python -u -B research/vm_bootstrap/sptm_shared_export_relocated_check.py --reference-name C-v2
```

The target was saved before C execution. C-v1's missing parent build
directory failure is retained; C-v2 creates that directory before invoking
the existing builder. Old passed guest instructions were not rerun.
