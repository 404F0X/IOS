# SPTM bootstrap leaf lookup and permission stores

`sptm_page_permissions.c` reconstructs target `87100..872B0` and
`877A8..8789C`, relative to SPTM base `FFFFFFF027000000`. The algorithm reuses
the existing `research/sptm_startup_memory/mapped_view.c:67..122`; the new
implementation retains the actual target's access PCs, early diagnostics,
stack writes and architecture boundaries.

## Implemented paths

- `87100`: bootstrap root lookup at `5BB30`; translation through the shared
  `A5A58/A5A60` physical-to-virtual rows or the explicit linear mapping;
  three-level table walk using the original image's level shifts and masks.
- `877A8`: MMU/phase checks, actual leaf lookup, valid-attribute check, old-PTE
  reads and the permission store at `87820`.
- Missing globals, translation rows, PTE bytes and immutable geometry retain
  the first target read or diagnostic boundary.
- `87824` DSB ISHST is an architecture action, kind 11. The default runner
  retains this unknown boundary after the preceding PTE store. The later
  `8783C -> 86C4C` invalidation call and final barriers remain explicit
  dependencies.

`declare_inputs` supplies only 48 bytes of immutable target geometry. Fresh
software fixtures explicitly declare root PA, table slots, translation rows,
MMU flags and attribute values. They supply no native boot or TLB state.

## Result

`Q/sptm-page-permissions/checks.json` records 12 new cases, **838 original
instructions**, all passing against the structured C implementation. Ordered
public accesses, applicable RAM, strict/pending boundaries, architecture
events and completed leaf-return values match. GCC `-Wall -Wextra -Werror`
passes. Successful callee services: zero.

The successful permission-store fixture changes the actual selected leaf PTE
and stops at `87824`, before executing the unknown DSB. Other cases cover a
complete leaf return, missing root/rows/PTE/geometry, invalid intermediate
PTE, invalid attribute, inactive MMU, forbidden phase and linear translation.
Original targets were executed once and saved before the C run.

The allocator's independent fixture attribute `0x2D` is outside this callee's
accepted range. A future composed positive software fixture must declare an
accepted attribute upstream; `0x2D` must retain the real diagnostic when a
valid leaf is reached.

Native boot remains dependent on the actual root PA, original table bytes,
loader mappings and hardware invalidation semantics. The next connection is
the actual IO query and allocator, consuming their own computed state.

## Saved evidence and entry point

`Q` is `C:/Users/Color_Fox/apple-research-generated/20261210`.
The output directory contains original inputs, image binding, all original
targets and fault-before Frames, C outputs and per-case differences.

Run `research/vm_bootstrap/sptm_page_permissions_check.py` in the existing WSL
venv only when the implementation or inputs change; saved targets are reused.
