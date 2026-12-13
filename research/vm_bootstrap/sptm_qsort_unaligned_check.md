# Complete misaligned and odd-width qsort paths

`Q/sptm-qsort-unaligned/C-v1/checks.json` is
**PASS_SPTM_QSORT_UNALIGNED**. Three new raw function ABIs cover misaligned
four-byte records, eight-byte records aligned only to four bytes, and
odd-width nine-byte records. Each complete original sorts and returns
through its own authenticated main frame to `S+89098`. The existing C
closures already reproduce these byte/word paths; no implementation patch
was required.

| New raw ABI | Array alignment | Actual checked swap loop | Retired beats |
| --- | --- | --- | ---: |
| `raw4B-offset1-byte` | mod4=1, mod8=1 | byte at `6DBCC` | 156 |
| `raw8B-offset4-word32` | mod4=0, mod8=4 | 32-bit word at `6DB8C` | 78 |
| `raw9B-offset2-byte` | mod4=2, mod8=2 | byte at `6DBCC` | 351 |

These three cases use the declared duplicate-key permutation
`5,5,9,1,5,8,2,5,7,3,5,6,4,5,0,9,5,1,8,5,2,7,5,6`.
The four-byte records contain the complete u32 keys. Eight-byte records add
distinct u32 tags; nine-byte records add the same tags and an additional
distinct payload byte. Every case finishes with descending keys and exactly
the original complete record multiset. All tag and payload-byte associations
and the target's exact equal-key ordering match C.

The full paths execute the genuine checked helper calls for initial pivot
(`6D274`, twice), left/right equal-key groups (`6D370/6D474`, five/four
times), crossings (`6D530`, five times), and insertion (`6D870`, twelve
times), per case. Each common group-consolidation call at `6D5FC/6D650`
retires twice. The actual `6DB0C` helper performs the selected 32-bit or byte
loop with its original bounds, scratch registers and memory access PCs.
Every case reaches three real main-sort calls and their private frames;
each makes 57 comparisons and 32 exchanges.

| Complete differential evidence | Misaligned4B | Misaligned8B | Odd9B |
| --- | ---: | ---: | ---: |
| Recovered SPTM words, including own one-word PACIA producer | 4,515 | 3,721 | 6,660 |
| Caller-owned callback words | 456 | 456 | 456 |
| Combined original words | 4,971 | 4,177 | 7,116 |
| Ordered accesses and VA-to-PA paths | 1,855 | 1,543 | 2,635 |
| Mutable physical bytes compared | 85,772 | 85,868 | 85,892 |
| Actual PAuth events | 74 | 74 | 74 |

Every ordered access, actual translation, mutable physical byte, PAuth event,
standard key, all 31 known GPRs, SP, NZCV and preserved SIMD match. Status
is zero, returned is one, and strict/pending lists are empty. Successful
callee services and reexecuted earlier passed guest scopes are zero.

The frozen scalar fixture's caller-owned callback reads only the four-byte
key at each valid row+0. The checker validates all 114 callback reads per
case against the declared array, record stride and key width; it never reads
a neighboring record or an unavailable field. Original CPU execution
retires all eight callback instructions on each comparison; the three cases
separate 1,368 fixture words from 14,896 recovered SPTM words. The callback
instructions are explicit raw fixture code, not recovered SPTM instructions.
Each original/C recipient signs its own pointer with actual `88690 PACIA`;
C independently recomputes its ancestor, RAM, keys and structured callback
reads on its own Bus. Target Frame/RAM/keys are never C inputs.

The output is a junction to
`G:/Hackergame/research/apple-research-results-20261212/sptm-qsort-unaligned`.
It retains the pre-execution experiment, raw inputs, per-case source/fixture
bindings, separate original pointer producers and complete targets, all-read
proofs, and `C-v1` source/result snapshots. All three targets were saved
before C was built or run. The unchanged 32,234-word MMU/full438 ancestor is
reused after its complete read proof. Frozen small/median/scalar/groups
checkers and their passed guest scopes are reused without modification or
reexecution.

These cases complete the requested byte/word successful paths, including
duplicate-key common helpers. Existing unknown-callback/entry, bounds and
canary failures keep their strict/dependency boundaries. This remains an
explicit function ABI with unchanged native boot admission.

Run from the IOS source root:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_qsort_unaligned_check.py --reference-name C-v1
```
