# Live layout to its first boot allocation

`sptm_layout_first_allocation_check.py` connects the active88770 layout frame,
its workspace/metadata producer and the actual88D1C BL87334. The first
allocation returns to88D20 with PA30086A4000. The enclosing88770 frame remains
active. Original and independent C each use their own recipient throughout.

The explicit raw function ABI is the full-RAM case from
`Q/sptm-boot-layout-workspace-relocated/full-ram`: virtBaseFFFFFE0010000000,
physBase3000000000, firstAvail3002180000 and memSize10000000 hex. Raw workspace
bounds/descriptors/backing precede either execution. Layout itself publishes
the262144-byte dense metadata table, page kinds and pool counters. The
allocator consumes those products directly on the same Bus.

The original resumes its saved17990-word workspace checkpoint and executes
only1396 new words: the actual BL and allocator. C independently rebuilds
the ancestor, layout, metadata and allocation from raw inputs. No original
CPU, memory or key outputs enter C. The32,234 original ancestor words and
saved workspace prefix are not executed again.

`Q/sptm-layout-first-allocation/C-v1/checks.json` records PASS:
19386 total scope words,264730 ordered accesses and365956 mutable physical
bytes, including private stacks. VA/PA paths, known GPR/SP/NZCV, standard keys
and architecture events match. There are85 PAuth events and4094 DC ZVA events.
The initial summary counted all4179 architecture events under the PAuth
label; `report-v2/checks.json` corrects the statistics using the saved records,
with zero additional original or C execution. The checker now reports these
categories separately. The original summary and all raw records are retained.

Reproduction in the existing researcher WSL environment:

```text
python -u -B research/vm_bootstrap/sptm_layout_first_allocation_check.py
```

This is a software function ABI after independently produced real-MMU state.
Actual-main/native admission remains false. Native BootArgs/runtime DT,
final loader allocation and hardware vendor enforcement remain upstream
dependencies. The earlier actual-main zero-AVAILABLE boundary is preserved.
