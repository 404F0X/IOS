# SPTM region producer 88618

The actual T8132 **21G101 SPTM** descriptor-to-region producer is implemented,
followed by the reused Apple Libc qsort algorithm and the real `88750` region
comparator. Twelve fresh cases pass: **4,599 instructions across saved
targets**, complete public RAM/row order, comparison count, exact ordered
merge accesses, and strict/pending state. The AP21G93 kernel is a separate
source domain.

## Code and source boundary

`sptm_boot_regions_check.bind(k)` binds all 859 saved words from
`boot_layout_words.py:88618..88770` and the complete `sort_words.py` qsort
closure to the original SPTM payload. `Q/sptm-boot-regions/source.json`
records original byte offsets and decoded words. Target execution starts at
`S+88618`, where `S=0xfffffff027000000`, and actually runs its original
PACIA/tail-call/qsort/comparator instructions. No host sort or successful
callee result is installed into the target.

The C merge keeps original access PCs. The final sort is an explicit
**algorithm semantic boundary**: the bridge reads/writes its own recipient
Bus with **PC0**, sets `result.semantic_sort=1`, and executes
`vm_sptm_region_sort_rows`. That function reuses the existing source-derived
`community_qsort` in `sptm_io_sort.c`, retaining the Berkeley BSD license and
Apple Libc commit `a61a5933206342413af76579500f313a045c1c33`,
`stdlib/FreeBSD/qsort.c`. The previous IO comparator/API is unchanged.

The region comparator reads **unsigned32 pages at row+16**, sorting in
descending order. It returns +1 when a.pages<b.pages, -1 when greater, and
0 when equal. All24 bytes travel together, including raw destination padding.

This boundary does not model generic qsort's PC/stack/register/fat-pointer
fault effects. Target internal qsort/comparator PCs and C PC0 transfers are
excluded from ordered-access comparison. Their resulting entire public RAM
and tagged row order remain compared. Both original functions are void;
`result.value` stays0 and incidental native qsort X0 is outside the contract.

## Actual merge behavior

- Input descriptor count: `S+A5410`, unsigned32. Descriptors are40 bytes
  beginning `S+A5418`; physical/virtual/pages are at +16/+24/+32.
- First row is copied from `S+A5428/A5430/A5438` to `S+A5A60` by the actual
  `8863C..88660` loads/stores, including its stack copy. **A first row with
  zero pages is retained.** Subsequent zero-page descriptors are skipped
  immediately after `886D8`.
- The next descriptor merges only when both its VA and PA equal the current
  row's VA/PA plus `(uint64_t)old_pages<<14`. The VA mismatch and PA mismatch
  paths preserve their different reads at `88720` and `88708/8870C`.
- `886C8` adds page counts modulo2^32. Following adjacency checks use that
  newly wrapped count. New rows use the actual `8872C/88730` PA/VA/page stores.
- Final row count is published at `88678 -> S+A5A58` before sorting. Output
  rows have24-byte stride; the merge writes only the first20 bytes per row.
- Input count0 publishes the real panic dependency:
  `8874C -> 94A84`, return PC `88750`, x0=`S+D08E`, escaping stack argument
  `[caller_sp-0x30]=S+D0B7`. No successful panic service is supplied.

`result.rows` is the published row count. `comparisons` is the reused
algorithm's actual comparator invocation count. Status1/2 retain Bus read/
write failures; profile7 explicitly declares inactive pointer authentication.
Host scratch allocation and semantic transfer failures use PC0 and are
separate from native generic-qsort fault paths.

## Fixtures and integration

The checker exports `Result`, `bind(k)`, `declare_inputs(k,c)`, `abi(c,...)`,
`fixture(k,rows=...)`, `original(c,w,d)`, and `reference(lib,c)`.
`declare_inputs` only adds missing original canary storage; it retains any
already declared runtime canary bytes. Input descriptors/count and raw output
storage belong to the upstream producer or explicit fixture.

Build the bridge with **`sptm_boot_regions.c + sptm_io_sort.c`**, using the
existing fixed headers. A surrounding raw target may combine `bind`'s words
with `sptm_boot_barriers.original` directly: PACIA/BLRAA execute as native
Unicorn instructions on the explicitly inactive-PA CPU, with no target
semantic-sort interception. The standalone checker reuses the existing
IO-sort actual-instruction oracle, adapting the entry, raw blocks, and
comparator observation addresses.

Fresh fixtures supply finite40-byte descriptors, A5 raw output slots with
distinct +20 padding tags, a private raw stack, and an explicit software
canary. The target executes with the four SCTLR PA enable bits clear at EL1.
All original targets were saved before the independent C implementation.

| Fresh case | Published rows | Comparisons | Result |
| --- | ---: | ---: | --- |
| Single region | 1 | 0 | Exact RAM/accesses |
| Adjacent regions with intervening zero | 1 | 0 | Pages merge to6 |
| VA adjacent, PA different | 2 | 1 | Distinct rows, descending pages |
| PA adjacent, VA different | 2 | 1 | Distinct rows, descending pages |
| First zero and later zero | 1 | 0 | First retained, later skipped |
| u32 merge overflow then another merge | 1 | 0 | Final pages5 |
| Eight equal-page regions | 8 | 10 | Exact unstable order |
| Ten mixed-page regions | 10 | 24 | Exact full row order |
| Count0 | — | 0 | Real94A84 pending |
| Missing input count | — | 0 | Read strict8862C/4B |
| Missing second descriptor VA | — | 0 | Read strict886F0/8B |
| Missing second output pages | — | 0 | Write strict88730/4B after PA/VA |

The equal-page output indices are **`[7,1,2,3,4,5,6,0]`** in target and C.
This preserves the real unstable ordering and replaces the old insertion
oracle's stable ordering for the new production bridge.

Evidence is in `Q/sptm-boot-regions/checks.json`, `C/checks.json`, saved
inputs/targets, and per-case differences. Two target-recorder issues were
fixed before C execution: normalizing the actual unmapped external panic
fetch, and omitting a contiguous display of deliberately absent output
bytes. `oracle-collector-failures.json` records these; the original panic
fetch result remains `count-zero-real-panic-unparsed-failure.json.gz`.
Those new-scope collector retries cost55 additional original instructions
(total **4,654**, including retries). Existing IO cases were not rerun.

Commands from R in the WSL venv:

```text
python -u -B research/vm_bootstrap/sptm_boot_regions_check.py --targets-only
python -u -B research/vm_bootstrap/sptm_boot_regions_check.py
```

Compilation uses `gcc -std=c11 -O2 -fno-strict-aliasing -Wall -Wextra -Werror
-shared -fPIC`. Remaining native boundary: the actual94A84 panic implementation
and generic qsort CPU/fault modeling; active PA is outside profile7.
