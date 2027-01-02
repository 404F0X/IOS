# Actual main table reserve and first commit barrier

This controller continues the real same-main `88F14` inventory recipient,
retaining its actual 22 descriptors, source top `0x3009080000`, 7,136 AVAILABLE
pages, own roots and BootKC-rs workspace. It never selects the small
descriptor function-ABI fixture.

`Q/sptm-main-source-tables/C-v1/checks.json` records
**PASS_SAME_MAIN_SOURCE_TABLES**. The original executes **3,845,516 new
words in 34 resumable segments**, after reusing the passed inventory's
550,242-word scope without guest reexecution. Its independent C chain
recomputes every producer from raw source inputs and also passes the full
inventory predecessor comparison.

The independent C result completes all **34,798 reserve calls**:
32,750 descriptor-page calls and 2,048 protected-window calls. It then
consumes the first real 19-page descriptor in commit and stops strictly
before **`88208 DMB ISH`**, word `D5033BBF`. Both recipients retain the first
19 leaf PTE stores and their 19 metadata halfword increments before this
strict boundary; the enclosing descriptor has not returned, so its
`processed` counter remains zero. The stream matches all **1,648,253
ordered accesses and translation paths**, **69,832 architecture events**
and one strict barrier event. Full mutable RAM (1,039,934 bytes), own keys,
known registers (`0x7ff80001`), SP/NZCV and pending calls also match.

The original's incremental proof is in `original-segments.json`;
`C-v1/*-stream-check.json` save the complete stream comparisons.
`C-v1/first-commit-partial.json` records the first descriptor's retained
stores and metadata counter. All paths are beneath
`Q/sptm-main-source-tables`, backed by G.

## Bounded evidence and continuation

The original saves a complete own checkpoint after each 1,024 actual reserve
calls, before caller PCs `88F94`, `88FD8` or `89018`. Each segment has its
own full fetch/VA-PA/access/action journal and ends with its real frame,
RAM and keys. The next segment restores that own state and starts at the
saved PC. Passed predecessor logs are referenced by lineage and are not
copied into every segment. No passed guest instruction executes again.

The C producer chain runs independently from raw source inputs. Its reserve
and commit run continuously on its own recipient. Bus wrappers flush new
rows, paths and events to compressed blocks every 16,384 accesses, then
remove only those new entries from the live parent journal arrays. Parent
snapshots were already taken before the continuation. New CPU PAuth journal
entries are drained in the same way. The final result retains the own
frame/RAM/keys, counters and stream manifest.

Comparison reads one compressed block at a time and checks every ordered
access, translation path and architecture event, followed by complete RAM,
own keys, known GPRs, SP/NZCV, pending calls and exact strict boundary. The
independent C inventory snapshot is also compared with the passed original
predecessor. No saved original state enters C.

The approved additive
`sptm_main_source_inventory_check.reference(..., continuation=None)` hook
passes `inventory_result` and `inventory_state` with the existing live
context. It preserves the default output. The new controller borrows
`ctx.ctrr_bus`; no consumer state-entry extension or register/query-global
override is needed.

## Memory and architecture policy

The initial software DRAM resource remains the predecessor's own
AVAILABLE-derived `[0x3009080000, 0x30090E8000)` storage. Later allocated
table pages gain only bytes written by the actual allocator/bzero/PTE
stores. Mapping a CPU API transport page for a write checks physical
capacity and initializes only already-known bytes; every guest read still
passes through authoritative `LoaderBacking` and its actual MMU walk.
Unwritten bytes remain unknown. No finished table is supplied as input.

`LDADDH` read/write annotation uses its single actual effective address.
PAuth executes the existing real software CPU instructions with each
recipient's own keys. Leaf DMB/ISB are recorded as unknown and halt before
execution. Native startup, hardware ordering completion and protection
enforcement remain unresolved. After the first DMB boundary, actual barrier
completion and the remaining descriptor commit continuation are unexecuted.

Run with the project's WSL Python and a pre-existing G-backed output:

```text
python -u -B research/vm_bootstrap/sptm_main_source_tables_check.py
```

`--targets-only` advances or resumes saved original segments;
`--reference-only` runs the independent C chain and writes its stream.
Both preserve their process session across observation timeouts. Completed
segments and C results are loaded on later invocations. Failures and partial
original checkpoints are retained under the same output directory.
