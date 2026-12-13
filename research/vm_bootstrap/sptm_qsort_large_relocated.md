# Real large-qsort caller, partition, recursion and return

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

Use `fixture(recursive=True)` for the new raw declaration. Default CLI now
selects this scope and reference C-v4; `--partition` explicitly selects the
preserved eight-row continuation. The exported State/Result ABI is unchanged.
Unimplemented alternatives remain direct scalar swap arms and the
count>=41 sampling block beginning `6D0FC`.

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
`S+6D01C` execute the caller prefix from their own input. `S+6D934` and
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
