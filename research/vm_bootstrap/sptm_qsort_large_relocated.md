# Real large-qsort sampling, partition, recursion and return

The current closure enters `6D0FC` for count>=41 on the main prefix's live
frame. It constructs the actual three-record samples and calls the real
`6D934` median at `6D138`, `6D190` and `6D1DC`; each call retains its own
private PAC frame. The selected records join the shared fourth median at
`6D23C`, followed by the existing checked swap, partition, smaller-side
recursion, larger-side tails and authenticated main return. A sampled tail
uses that same sampling block and active main frame.

`Q/sptm-qsort-sampled-relocated/C-v6/checks.json` is
**PASS_SPTM_QSORT_SAMPLED**. Its new raw function ABI contains 64 aligned
24-byte records with page counts `((37*i+11)%64)+1` and distinct original
addresses/tags. The original returns to `S+89098` with counts `64..1`; all
24 bytes of each original record are preserved.

- 22,067 original scope words include the own four-word PACIA comparator
  producer; the subsequent qsort call executes 22,063 words. The saved
  target predates both independent C results and is reused unchanged.
- All three sampling callsites retire once, in order before the shared
  fourth median. The final-median callsite retires 13 times overall.
- The two recursive callsites `6D6C8/6D6F8` retire seven/two times, with
  ten main-sort calls, 381 comparisons and 121 swaps.
- All 7,554 ordered accesses, every VA-to-PA translation, 87,180 mutable
  physical bytes, 456 PAuth events and all standard keys match.
- All 31 known GPRs, SP, NZCV and preserved SIMD match at
  `FFFFFE001870D098`; status0, returned1, empty strict/pending lists and
  zero successful callee services.

The new directory is a G-backed junction under the existing result root.
It retains `experiment.json`, raw `input.json.gz`, source bindings,
`pointer-producer-target.json.gz`, `target.json.gz`, the ancestor all-read
proofs and both C snapshots. C-v5 already passed the sampled path; C-v6
retains that C implementation and adds checks for the ordered four median
calls and complete raw-record preservation, plus updated header comments.
Its C recipient freshly recomputes the ancestor, RAM, keys and signed
comparator from raw input. Target Frame/RAM/keys are never supplied to C.
The unchanged 32,234-word ancestor is reused after its complete read proof;
earlier eight/twenty-row and small-median guest scopes are not rerun.

Default CLI selects `--sampled` and C-v6; `--recursive` selects the preserved
twenty-row fixture and `--partition` the saved eight-row continuation.
Unexecuted direct scalar/alignment swap alternatives remain strict at
their original code boundaries. Those row/alignment alternatives are the
next gap; this experiment exercises aligned 24-byte rows.

## Preserved twenty-row recursive experiment

The current closure implements both smaller-side recursive calls at
`6D6C8/6D6F8`, calling the existing real main/insertion closure or itself on
the same Bus, and the larger-side tail paths `6D6DC->6D0D4` and
`6D714->6D08C`. Tails reuse the active main frame, recompute flags when the
real path requires it, create the actual median records at `6D0DC..6D23C`,
and continue partitioning. Each recursive main call retains its own canary,
private stack, PACIBSP/RETAB and unchanged comparator signing provenance.

`Q/sptm-qsort-recursive-relocated/C-v4/checks.json` is
**PASS_SPTM_QSORT_RECURSIVE** on one new raw20-row function ABI. The declared
input page counts are
`5,18,2,15,9,20,1,12,4,17,7,14,3,19,6,11,8,16,10,13`; the actual original
returns to `S+89098` with counts `20..1` and corresponding original
records/tags intact. It retires `6D6C8` twice and `6D6F8` once, with four
main-sort calls in total.

- 4,699 new original words, including the new own four-word comparator
  pointer producer; `newly_executed_words=4695` in the combined target counts
  its subsequent original call after that just-saved producer.
- 1,707 ordered accesses and every VA-to-PA translation match.
- All 86,124 mutable physical bytes match, including nested private frames.
- 94 real PAuth events and all standard keys match; 71 comparisons, 27 swaps.
- All 31 known GPRs, SP, NZCV and preserved SIMD match at
  `FFFFFE001870D098`, status0, `returned=1`, no strict or pending dependency.
- The unchanged32,234-word MMU/full438 ancestor passes its complete read
  proof; no earlier small/median/eight-row original guest scope is rerun.

`experiment.json` preceded the new original. `input.json.gz`,
`pointer-producer-target.json.gz`, `target.json.gz`, source bindings and
`C-v4/C.json.gz` retain the complete artifacts in the G-backed junction.
The target was saved before C, which freshly produces its own ancestor RAM,
tables, keys and signed comparator. The C-v3 snapshot is preserved. No new
change to the small-qsort source/header was needed for this extension.

Use `fixture(recursive=True)` for this raw declaration. Its original CLI
selected this scope and reference C-v4. The exported State/Result ABI is
unchanged. C-v4's count>=41 boundary at `6D0FC` is implemented by the current
sampled closure described above.

## Preserved eight-row partition experiment

The C-v3 implementation extended the saved median/caller closure through
the real `6DC10` swap thunk, `6DB0C` checked swap, two partition scan loops,
equal-key groups, crossing/group swaps, bounded insertion and main's canary
and authenticated return. The saved eight-row input returns to
`FFFFFE001870D098` (`S+89098`) with status 0, `returned=1`, empty pending.

`Q/sptm-qsort-partition-relocated/C-v3/checks.json` is
**PASS_SPTM_QSORT_PARTITION**: 701 new original words, 185 reused scope words
(886 total), 316 ordered accesses, 85,836 physical RAM bytes including every
private stack, 24 PAuth events, all standard keys, all 31 known GPRs, SP,
NZCV and preserved SIMD match. The real path makes 17 comparisons and two
swaps. Its partition is followed by the actual bounded insertion call at
`6D68C`; that returns completed at `6D690` and takes `6D73C` to the outer
RETAB. The existing rows were already descending, so this source input does
not reach recursive calls. Its C-v3 snapshot retained recursive dispatch as
pending; current C-v4 implements those calls. Direct scalar swap alternatives
retain exact code boundaries. No semantic sort service is used.

The new output is a G-backed junction with experiment, raw input,
`eight-row-prefix-read-proof.json`, source binding, saved original target and
independent C result. The target was saved first and resumes the 185-word
original's own pending Frame. Its 81-word small prefix and 104-word median
closure were not reexecuted. C freshly reconstructs all 886 scope words'
effects from the raw input and own ancestors. The previous C-v2 snapshot and
target in `Q/sptm-qsort-large-relocated` are preserved.

The only additive change to `sptm_qsort.c/.h` exposes
`vm_sptm_qsort_swap_state_at_reference` with the same State/Result signature:
entry `S+6DB0C`, ordinary live LR, plain RET, no private PAC frame. Existing
small-qsort and insertion implementations are unchanged. Large's returned
State and `reference(..., continuation=None)` remain the composition API.
That experiment's output is `Q/sptm-qsort-partition-relocated`, reference
name `C-v3`.

## Preserved first caller experiment

The original C-v2 `sptm_qsort_large.c` composed the PC-aware qsort entry with the real
`6D934` median closure, then implements caller `6D240..6D274`. The tested
eight-row path reaches `6D23C BL 6D934`, authentically returns to `6D240`,
copies the selected three-field record from `SP+1C8` into `SP+168`, constructs
the other swap record at `SP+180`, and reaches `6D274 BL 6DC10`.

That experiment's retained dependency was target `S+6DC10`, return PC `S+6D278`,
explicit argument mask `3` (`X0=SP+180`, `X1=SP+168`), with live `X20` and SP
available in the returned State. `returned=0`, status `4`. The eight raw rows
remained in their initial order. Its `target.json.gz` is the new experiment's
original predecessor; every side effect is carried in that same original
recipient.

## API

`vm_sptm_qsort_large_state_at_reference(bus, image_base, entry, input_state,
return_pc, profile, invoke, opaque, result, output_state)` uses the existing
`sptm_qsort_state` and `sptm_qsort_result` layouts. Entries `S+6D014` and
`S+6D01C` execute the caller prefix from their own input. `S+6D0FC` accepts
the count>=41 prefix's live sampling State. `S+6D934` and
`S+6D240`, `S+6DC10` and `S+6D278` accept caller-produced live State for continuation. Profile 8
uses actual Bus actions 17/18 for PACIBSP/RETAB and 23 for BLRAA. The linked
median implementation authenticates `X22` with modifier `X17`, and executes
the bound `88750` comparator directly. Successful callee services are zero.

The new checker exports `fixture`, `bind`, `prepare`, `original(...,
resume=None)`, `build`, `rawcall`, `extra_action`, and
`reference(..., continuation=None)`. Its continuation receives the same live
recipient under `qsort_large_result` / `qsort_large_state`; it does not
redeclare input or sign the comparator again. Build links the frozen
`sptm_qsort.c` and `sptm_qsort_median.c` closures.

## Saved experiment

The new result directory is
`Q/sptm-qsort-large-relocated`, junctioned to
`G:/Hackergame/research/apple-research-results-20261212/sptm-qsort-large-relocated`.
`experiment.json` was saved before execution. Original input is the
unchanged raw eight-row ABI from
`Q/sptm-qsort-relocated/eight-rows-med3-boundary/input.json.gz`; only additional
instruction binding ranges are declared. `eight-row-prefix-read-proof.json`
checks identical CPU input, own ancestor PAuth keys, instruction words,
VA-to-PA paths and all ordered reads/writes of the saved 81-word prefix.
The original resumes its own saved pending Frame at `S+6D934`, with no raw
storage redeclaration. The earlier 32,234-word MMU/full438 ancestor is also
reused through its existing proof.

`target.json.gz` was saved before the independent C run. C recomputes that
ancestor, signs its own comparator with the real PACIA producer, and
executes qsort prefix, median and caller against its own live RAM and keys.

`C-v2/checks.json`: **PASS_SPTM_QSORT_LARGE_CALLER**.

- 104 new original words; 81 reused current-scope words; 185 scope words total.
- 97 ordered accesses, every VA-to-PA path and byte equal.
- 85,836 mutable physical bytes equal, including all private stacks.
- Six PAuth events and all standard keys equal; two comparisons, zero swaps.
- All 31 known GPRs, SP, NZCV and preserved SIMD agree at
  `FFFFFE00186F1C10` (`image_base+6DC10`); mask `0x7FFFFFFF`.
- No old passed guest scope was reexecuted and no target RAM/Frame/keys are C input.

`C-v1/build.json` retains the first compile failure (`-Werror=clobbered` on
the entry argument around `setjmp`); moving dispatch into a structured
helper fixed it. The target was reused unchanged for C-v2.

Run from R:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_qsort_large_relocated_check.py
```

This remains an explicit function-ABI software domain. Its retained raw
eight-row input and real comparator producer provide the downstream caller
closure; native loader provenance is unchanged.
