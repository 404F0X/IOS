# 21G93 Mach-O query leaves

`macho_query.c` implements `strncmp` at `K+7FC6950` and
`getsectbynamefromheader_64` at `K+85CF034`, where
`K=0xfffffe0000000000`. Function boundaries come from this payload's member
`LC_FUNCTION_STARTS`: `[7FC6950,7FC6ADC)` and `[85CF034,85CF12C)`.
The section helper executes the same structured comparison implementation
for its segment name, section name, and section's segment name checks.

The implementation preserves the initial byte loop, short aligned loop,
16-byte vector loop, overlapping final vector window, and the second-string
page-edge path. Each vector load makes two ordered 8-byte Bus reads at the
original load PC. A zero or unequal vector byte reaches `7FC6A8C`, which
reads the actual immutable 16-byte index literal at `K+7FC6940`; the first
matching lane is calculated from these Bus bytes. No literal bytes are
embedded in the C. Traversal rereads `ncmds` and `nsects` at their actual PCs,
and preserves the `MH_OBJECT` filetype branch.

## Integration

The committed `macho_query.h` is the ABI. The entry arguments are the real
31 registers and callee-entry SP; `return_pc` is the opaque caller return.
`profile=7` supplies the existing software component's inactive-PAuth and
opaque-return convention. Without opaque-return support the entry
`PACIBSP` is a strict architecture boundary. Neither leaf invokes an
external service or constructs missing RAM/architecture state.

`macho_query_check.py` exports `bind(k) -> (words, decoded, receipt)` and
ctypes `Result`, matching the header. Link only `macho_query.c`. Root can
use its own same-Bus reader, writer, and `Result` directly; there are no
stack arguments or global runtime inputs. The comparator saves 16 bytes
below entry SP. The section helper saves 80 bytes and calls the comparator
at its own SP, giving a maximum 96-byte private stack requirement. Real
prologue/epilogue accesses still use the Bus, so absent stack memory fails
at its original load/store PC. Callee saves do not escape either function.

## Saved experiment

Evidence is in `../../vm-macho-query/` (relative to the repository root).
`experiment.json` predates target execution. Each original CPU3 target was
saved before C compilation; inputs and targets are cached independently.
The current firmware supplies the complete 5,312-byte kernel Mach-O header
and its actual segment/section query names. No produced runtime memory is
imported. `source.json` records every function word; `read-only-source.json`
records the kernel header provenance and index literal.

`checks.json` and `C2/checks.json`: **44 cases, 17,057 retired original
instructions, PASS_MACHO_QUERY**. Cases cover scalar difference/NUL/count,
aligned short input, vector equality and overlapping windows, vector
mismatch/NUL lane selection, both second-string page-edge transitions,
all 19 current-kernel segments with sections, and unsuccessful lookup.
Strict cases retain absent first/second scalar bytes, either vector's
second 8-byte beat, absent lane-index literal, absent second stack spill,
missing `ncmds`/load command/query name. Missing literal stops exactly at
`7FC6A8C`, `K+7FC6940`, width 8. All ordered public accesses, complete
applicable RAM, architecture events, strict status/PC/address/width, and
successful return values match. Private callee stack bytes are excluded
from public RAM/access comparisons. Successful callee services: zero.

`C/build.log` and `C/macho_query.c` preserve the first `-Werror` compile
failure (misleading indentation); `C2` preserves the corrected source,
build log, independent C results and per-case comparisons. The corrected
build uses `gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.
The checker reuses saved originals and C results; no earlier passed scope
is re-executed to produce documentation.

Run the new experiment with the WSL project interpreter:

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/macho_query_check.py --reference-name C2
```

Native pointer-authentication execution remains a dependency outside this
profile; opaque returns are the declared software ABI.
