CPU caller's first real stack allocation
=======================================

Input is the complete saved Frame/RAM/finite/pipeline context at actual87334,
from `runs/sptm-cpu-caller/20261210T095417.259880Z/continued.json`.
The actual caller supplies kind1, one page, pool2 and return PC89714. The
existing87334 body, bzero,8789c and87100 execute directly on that inventory.
No additional page, leaf mapping, TLB entry or architecture sample is supplied.

New result is `runs/sptm-cpu-stack/20261210T095844.844967Z/checks.json`.
The new path executes1567 original instructions,259 distinct original words.
Complete integer/SIMD Frame, RAM and ordered data-access bytes match the
original words in Unicorn. The independent readable C reuses allocator.c and
implements the actual unmap validation/table-lookup prefix. Its persistent RAM
and ordered persistent write bytes match the saved new raw result. C was run
against the saved entry/result after the target run, without replaying target
instructions or previous CPU/caller/layout checks.

Actual committed producers
-------------------------

*874dc updates pool2 used13 ->14.
*87544 writes kind1 at dense row109+2 (`B+1806d2`).
*The real bzero clears16384 bytes at `B+174000`, the published region VA for
  PA8001b4000.
*8789c attempts to remove that guard page's bootstrap mapping before returning
  to89714. This call does not return:87100 finds the level3 slot
  `B+16e2e8`, whose current saved backing contains a5a5a5a5a5a5a5a5.
*87904 takes the invalid-PTE branch.879e4 calls94a84 with actual format
  `B+cec9` and page `B+174000`; execution stops at the existing strict947d4
  diagnostic service boundary. There is no PTE clear, LDADDH, DSB or TLBI.

The missing mapping view is explicit in the saved bytes. The actual level2
descriptor points to table PA8001ac000. The target's published region rows
convert that PA to `B+16c000`. That backing page contains a5 bytes. The existing
linear backing at `B+1ac000` contains a populated table, including the matching
offset2e8 descriptor00200008001b4603. That old linear location is a physical
backing index; its validity as a current virtual address has not been established.
The enclosing boot path still stops at890b0, before its translation transition
and later dense/sparse pointer publication. The staged896xx caller therefore
needs an explicit post-transition memory view before its lookup can describe
hardware execution. This observation is recorded in `table_alias_observation`;
the experiment does not install an alias or replace the invalid leaf.

CPU0+420/+428/+430 remain zero. Their actual later writers are89784,8985c and
896ec respectively; none executes before this allocation completes. The saved
continuation preserves the pool/kind/zero effects and the diagnostic Frame at
947d4. Connecting the region rows and actual pointer publishers to physical
backing is the next architecture/model boundary, before further stack producers.

Private readable C exposes a valid-leaf continuation boundary at87908. Its
current invalid-leaf path preserves the already committed writes and reports
the same947d4 stop, diagnostic call, format, page, slot and PTE. It supplies no
success for unmodeled valid-leaf maintenance.

Reproduce only the new path with cpu_stack_check.py; `--compare-recorded`
accepts this result directory to run only the independent C comparison.

The [PA-backed mapped-view continuation](mapped_view.md) executes the actual
dense/sparse pointer publishers, fixes the storage view and reaches all ten
CPU stack publishers. It records the precise slot PA as8001ae2e8; the table
base8001ac000 plus slot offset22e8 crosses the first8KiB of that16KiB page.
