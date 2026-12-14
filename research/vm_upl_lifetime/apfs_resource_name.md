# APFS resource-name snprintf

21G93 `snprintf@8497994` now has one reusable full-frame, PC-aware C entry.
Its 25-word wrapper enters the existing `_doprnt@8036178..8036F18` and
`snprintf_putc@84979F8..8497A28` C map, terminates the output, restores its
saved registers, and executes RETAB to the supplied return PC. The map's
words are checked against the same KC before compilation.

`apfs_resource_name_reference(bus, entry, input, return_pc, result, out)` uses
the caller's `mapper_bus`. State contains `x[31], sp, pc, nzcv, q[64]`, with
four-bit NZCV and Q registers stored as little-endian pairs of 64-bit words.
The caller supplies X0=buffer, X1=capacity, X2=format, and both variadic
string pointers at SP. Result includes the return count, strict boundary,
read/write/action counts, and retired words. Unsupported PCs and missing
data or architecture actions remain strict boundaries.

Architecture callbacks use action17=PACIBSP, 18=RETAB, 21=PACIA, 23=BLRAA.
The action operand is the input pointer, and `*result` supplies the modifier
and receives the architecture result. The new standalone cases explicitly
use an MMU-off, inactive-PAuth software ABI; both sides execute the actual
PAuth words on their own Unicorn CPU. The stack canary is an explicit
software caller-global input. `_doprnt_truncates` comes from the KC's
`__common` S_ZEROFILL declaration.

The C bridge links the generated `map/map.c` plus `apfs_resource_name.c`.
Python `build(kernel, source_map, output)` returns
`(kc, library, words, decoded, receipt)`, with the existing code asset at
`Q/typed-data-heap-init/map`. Python `original(case, words, decoded)`,
`reference(library, case, words)`, and `compare(case, original, C, out)`
accept caller-selected buffer, capacity, stack, and return PC. A case carries
`entry, registers[31], sp, stop_pc, initial_nzcv, initial_q, blocks, writable,
expected` (hex output bytes), plus provenance flags. `APFS_caller_connected`
is propagated from the case.

The two independent function-ABI inputs use this KC's `%s%s` (VA797235A,
file96E35A), `NO-NAME` (VA797234A, file96E34A), and
`/..namedfork/rsrc` (VA79716F9, file96D6F9). The second basename is explicitly
declared software UTF-8 `普通文件.txt`. The formatter copies UTF-8 bytes;
its return count measures bytes.

New results are in
`Q/sptm-boot-region-transition-live/apfs-resource-name/checks.json`:

| Input | New original words | Ordered accesses | Output bytes |
| --- | ---: | ---: | ---: |
| Default name | 936 | 259 | 24 |
| Software UTF-8 name | 1188 | 331 | 33 |

Both cases match all GPRs, SIMD, SP, PC, NZCV, the full declared RAM, exact
retirement order, ordered accesses, and architecture events. The trailing
NUL and untouched destination tail are checked. Their original targets were
saved before the C executions. These are independent snprintf ABIs; the
continuous APFS metadata/allocator predecessor remains a separate input.

Run only these new cases with:

```sh
/home/researcher/apple-research/.venv/bin/python -B research/vm_upl_lifetime/apfs_resource_name_check.py
```
