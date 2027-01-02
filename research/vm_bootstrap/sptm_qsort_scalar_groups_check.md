# Complete direct32/64 scalar partition side groups

`Q/sptm-qsort-scalar-groups/C-v1/checks.json` is
**PASS_SPTM_QSORT_SCALAR_GROUPS**. Two new complete raw function ABIs cover
all six previously pending direct32 pivot/crossing and direct32/64 equal-key
side-group arms. Both original executions sort their records, finish the
real smaller-side recursion and larger-side tails, and return through their
own authenticated main frames to `S+89098`.

The raw key sequence is
`5,5,9,1,5,8,2,5,7,3,5,6,4,5,0,9,5,1,8,5,2,7,5,6`.
One case contains 24 four-byte keys; the other contains 24 eight-byte records
with the same keys and distinct high-u32 tags. The fixture is declared before
execution. Completed arrays or frames are never repaired. Both cases finish
with descending keys and preserve every complete record's multiset. The
eight-byte case retains each original key/tag association, including the
target's exact ordering within equal-key groups.

| New actual arm | Raw4B executions | Raw8B executions |
| --- | ---: | ---: |
| Direct32 pivot `6D2A8..6D2CC` | 2 | 0 |
| Direct32 crossing `6D560..6D580` | 5 | 0 |
| Direct64 left equal-key group `6D378..6D39C` | 0 | 5 |
| Direct64 right equal-key group `6D47C..6D4A8` | 0 | 4 |
| Direct32 left equal-key group `6D3A4..6D3C8` | 5 | 0 |
| Direct32 right equal-key group `6D4B0..6D4DC` | 4 | 0 |

Each arm retains its original CMP/CCMP predicates, trap boundary, scratch
registers and scalar load/store PCs and widths. In particular, the right
side-group arms preserve their real `SP+50` reads, temporary X21 and common
tail restoration. The crossing arm's upper-bound predicate follows the
original carry flags. No direct arm delegates its exchange to a semantic
memswap.

The existing common group-consolidation calls at `6D5FC` and `6D650` each
retire twice per case. Their actual `6DB0C` helper executes eleven four-byte
beats at `6DB8C` in raw4B and eleven eight-byte beats at `6DB40` in raw8B.
No small/median interface changes were needed for these duplicate-key paths.

| Complete-path evidence | Raw4B | Raw8B |
| --- | ---: | ---: |
| Recovered SPTM words, including own one-word PACIA producer | 2,543 | 2,507 |
| Caller-owned callback words | 456 | 456 |
| Combined original words | 2,999 | 2,963 |
| Ordered memory accesses and VA-to-PA paths | 1,041 | 1,013 |
| Mutable physical bytes compared | 85,772 | 85,868 |
| Actual PAuth events | 74 | 74 |
| Comparisons / exchanges / main-sort calls | 57 / 32 / 3 | 57 / 32 / 3 |

For each case every ordered access, translation, physical byte, PAuth event,
standard key, all 31 known GPRs, SP, NZCV and preserved SIMD match. Both
return with status zero, returned one, empty strict/pending lists and zero
successful callee services.

The callback boundary is the frozen scalar fixture's explicit caller-owned
eight-instruction row+0 unsigned-u32 comparator. Original CPU execution
really retires all eight instructions on each of 57 calls. Its words are
listed separately from recovered SPTM instructions: the two cases total
5,050 SPTM words and 912 caller-owned fixture words. Each recipient signs its
own raw callback pointer with actual `88690 PACIA`; C independently produces
its own ancestor, RAM, keys and signature and reads its own Bus. Target
RAM/Frame/keys are never supplied to C.

The result root is a junction to
`G:/Hackergame/research/apple-research-results-20261212/sptm-qsort-scalar-groups`.
It retains `experiment.json`, `inputs.json.gz`, both per-case input/source/
producer/target artifacts and complete `C-v1` source and result snapshots.
Both `target.json.gz` files were saved before C was built or run. The
unchanged 32,234-word MMU/full438 ancestor is reused after its all-read proof;
earlier passed guest scopes are not rerun. The frozen scalar checker and
small/median sources and interfaces remain unchanged.

All six requested scalar arms are covered. Unknown callback targets,
unknown entries and original bounds/canary failures retain their existing
strict/dependency boundaries. Further full-path coverage can exercise
misaligned or odd-width records through the existing checked helper loops.
This experiment retains the explicit function-ABI boundary and unchanged
native boot admission.

Run from the IOS source root:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_qsort_scalar_groups_check.py --reference-name C-v1
```
