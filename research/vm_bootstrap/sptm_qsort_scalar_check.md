# Actual direct64 qsort swaps on a raw8B function ABI

`Q/sptm-qsort-scalar-relocated/C-v3/checks.json` is
**PASS_SPTM_QSORT_SCALAR64**. Sixteen new raw8B records sort by their low
u32 key from the declared permutation
`5,14,2,11,9,16,1,12,4,15,7,10,3,13,6,8` into `16..1`; their high u32
tags remain attached. The original and independent structured C return to
`S+89098` with all known CPU state and physical memory equal.

This extends two formerly strict large-qsort arms:

- `6D27C..6D2A4`: the first pivot exchange checks the actual range flags and
  selected pointer, then executes the two original 8-byte loads and stores.
  This entry retires twice.
- `6D538..6D55C`: the crossing exchange retains the actual CMP/CCMP flags,
  upper-bound trap condition and original 8-byte load/store PCs. This entry
  retires six times.

Neither direct arm uses a generic memswap. The existing bounded insertion
closure also executes its direct64 load at `6D888` fifteen times. The
three main-sort calls retain their own private frames, stack canaries and
PACIBSP/RETAB. Checked group swaps still call the actual `6DB0C` closure.

The fixed recovered `88750` callback reads row+16, so it cannot compare a
normal 8-byte record. This experiment explicitly supplies caller-owned raw
callback code in a separate declared DeviceTree backing page. Its eight
instructions are BTI; LDR W8,[X1]; LDR W9,[X0]; CMP W9,W8; CSET W10,LO;
CMP W8,W9; CSINV W0,W10,WZR,HS; RET. They are fixture instructions, not
recovered SPTM code. The original CPU really executes them through its own
MMU and authenticated branch. The first fetch maps the declared physical
code bytes; no high-VA alias is installed.

The raw callback pointer and `E4FE` modifier are explicit ABI inputs at the
actual original `88690 PACIA X16,X17`. This one-word producer signs that
recipient's pointer before its qsort function-ABI join. C independently
recomputes its ancestor, RAM and keys, executes the same PACIA operation,
and reads its own Bus in a structured implementation of the exact admitted
callback shape. Its architecture CPU executes PACIA/BLRAA/RETAB; no callee
service supplies a comparison or sort result.

The result separates retired instruction counts:

| Scope | Retired words |
| --- | ---: |
| Recovered SPTM, including the one-word PACIA producer | 2,192 |
| Caller-owned fixture callback, eight words × 53 calls | 424 |
| Combined original trace | 2,616 |

All 864 ordered accesses, VA-to-PA translations, 85,804 mutable physical
bytes, 70 PAuth events, standard keys, 31 known GPRs, SP, NZCV and preserved
SIMD match. There are 53 comparisons, 25 exchanges and three main-sort
calls. Status is zero, returned is one, and strict/pending lists are empty.
The unchanged 32,234-word MMU/full438 ancestor is reused after its complete
read proof. Earlier passed guest scopes are not executed again.

## Additive callback interface

The existing small, median and large exported functions retain their old
signatures and default `88750` callback. Their new
`vm_sptm_qsort[_median/_large]_with_comparator_state_at_reference` variants
add a `const sptm_qsort_raw_comparator*` immediately before the Result and
output State arguments. The descriptor holds an explicit entry address and
eight instruction words. Only the exact fixture shape above is admitted;
other authenticated targets remain pending dependencies. The descriptor
propagates through median, recursive and insertion calls on the same Bus.
The shared shape validator is header-local, so median's existing standalone
build remains independent of small.c. `C-v3/median-standalone-build.json`
records a successful strict standalone link with `--no-undefined`.

## Retained artifacts and remaining boundaries

The Q directory is junctioned to
`G:/Hackergame/research/apple-research-results-20261212/sptm-qsort-scalar-relocated`.
It retains the pre-execution experiment, raw input, separate fixture-code
binding, original producer and complete target, proof files and all C
snapshots. `target.json.gz` was saved before any C run and reused unchanged.
The initial original harness's unmapped callback-page failure is retained
in `first-harness-failure.json`; adding first-fetch physical mapping fixed
the harness without changing raw input. C-v1 retains the GCC clobbered-local
build failure. C-v2 passed; C-v3 additionally retains median's standalone
link independence.

The direct32 pivot/crossing arms and direct64/direct32 equal-key side-group
arms remain strict at their original boundaries. This new raw input has
distinct keys and does not claim those branches. Native boot admission is
unchanged; this is an explicit generic-qsort function ABI.

Run from the IOS source root:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_qsort_scalar_check.py --reference-name C-v3
```
