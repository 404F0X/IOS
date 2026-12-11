# Independent original region-registration checks

`mmu_runtime_regions.c` independently models the retained machine's new
region operations. It reads the saved **initial** RAM and already admitted
image data through callbacks, and generates its own virtual writes. The
checker translates those writes through the same retained page tables and
compares the complete physical RAM and every GPR/SP/PC/NZCV. Target write
traces are not used to construct the C result.

The model covers:

- Nine 32-byte interval buckets at `50bfb0`, interval validation, circular-list
  insertion, bucket bounds and original 32/64-bit field arithmetic.
- Real 40-byte-node pop at `9d468`, consuming the existing `50aad0` inventory.
  An exhausted pool remains an allocator dependency; it receives no node.
- Serial CAS acquire/release at `50aad8`, with owner loaded from the same
  initial/live component's `d9e28`, preserving the original lock bits.
- The ongoing initialization's recursive status/canary check, actual saved
  register stack frames, range checks and caller argument production.
- The post-registration cross-bucket check and the first real `95e20` call.

Four saved runtime stages pass:

| Target | New original instructions | Independent result |
| --- | ---: | --- |
| `actual-CurrentEL-SPSel-DAIF-boundary` | 8 | Real CurrentEL4/SPSel0 path stops before unknown DAIF |
| `actual-runtime-page-regions` | 878 | File region table consumed, buckets/nodes and CAS transitions produced; historical unbound epilogue Frame retained |
| `actual-runtime-bound-page-region-return` | 4 | Actual common epilogue returns to `9d7e4` |
| `actual-runtime-after-regions` | 243 | Bucket validation and original mapping-descriptor caller reach `95e20` |

Total: **1133 new runtime instructions**, parent prefix replay0, new RAM
input0. All four stages pass original-word Unicorn comparison of all GPR,
SIMD, SP/PC/NZCV, complete RAM and ordered committed write bytes, alongside
the independent C complete RAM/Frame comparison. The registration C model
generates 110 write transactions. Its resulting nonempty buckets are:

| Index/type | Base page | Span pages | Circular head |
| --- | --- | --- | --- |
| 0/0 | `1000000` | `20000` | `5084f0` |
| 1/1 | `b8000` | `4000` | `508540` |
| 4/4 | `bc000` | `400` | `508518` |

Three existing nodes are consumed. Free head becomes `5084c8`; the lock
returns to zero. These values are read as result summaries only after the
independent algorithms have produced and compared all mutable state.

The separate original CPU-profile component executes five unchanged words:
`228 DAIFSet3`, `94a08 DAIFClr4`, `94754 CurrentEL`, `94760 SPSel`, and
`9d57c DAIF`. Explicit reset DAIF3c0/EL4/SPSel0 produces actual Unicorn
DAIF2c0, matching `Architecture.declare_reset_daif` over the retained original
MSR history. This is a non-native profile component; none of its CPU/RAM is
copied into the runtime. `original-CPU-profile.json` preserves the five
observations and counts them separately from the 1133 runtime instructions.

The cached `actual-runtime-page-region-return` file is a guest0 stale-library
diagnostic and is skipped. The checker also accepts a fresh final binding
where `actual-runtime-page-regions` directly executes the common epilogue and
returns to `9d7e4`; it applies that epilogue to its independent C state without
requiring the historical binding stop. No fresh target is rerun to test this
format path.

The current exact boundary is **PC95e20, error2/detail95e20**, with actual
caller-produced X0=`3c000`, X1=`3c000`, X2=`4000`, W3=`21b`, SP=`ea890`,
FP=`ea9c0`, LR=`9da28`. X0 and X1 are independently derived page-number
arguments from the saved descriptor; their equal values are not a PA/VA
conversion rule. The next worker owns the unbound mapping implementation.

Run only the checker against the already saved targets:

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_regions_check.py
```

C compiles with `gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.
`Q/ane-mmu-runtime-regions/checks.json` and `independent-checks.json` contain
the completed comparisons; per-stage oracle caches prevent their replay
when correcting the host checker. `source.json`, all target files and the
restore implementation remain owned by the main runtime producer.
