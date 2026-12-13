# Actual same-main regions, genuine sort and phase

`Q/sptm-main-source-regions/C-v1/checks.json` records
**PASS_SAME_MAIN_SOURCE_REGIONS_PHASE**, with **5,493 new original words**
and zero old guest or C-producer reexecution.

| Actual continuation | New words | Accesses | PAuth | Result |
| --- | ---: | ---: | ---: | --- |
| `89094 BL88618`, regions and genuine qsort | 2,569 | 939 | 42 | 12 regions, 2 sort calls, 29 comparisons, 13 swaps; return `89098` |
| Phase release-atomic and actual source DT | 2,924 | 604 | 92 | phase `0x17B`, three image conversions, format3; strict `89384 DSB ISHST` |

Each stage matches complete RAM, keys, ordered accesses, VA/PA paths,
architecture events, known CPU and strict/pending state. Final mutable RAM
is **1,041,022 bytes**, known GPR mask **`0x7ff80101`**. The current outer
layout frame and its signed return remain active. `C-v1/products.json`
records the actual 12 regions (16,375 pages, descending size) and published
image pointers: SPTM-ro `FFFFFE0018688000`, BootKC-ro `FFFFFE0038688000`,
TXM-ro `FFFFFE0028688000`. The optional pointer is zero.

The controller resumes the passed original and independent-C recipients at
their own `89094` commit checkpoints. It consumes the actual 22 main
descriptors and unchanged source-produced DT. `89094 BL88618` produces
regions and signs its own comparator, genuine authenticated qsort returns
`89098`, then the actual phase release-atomic and DT helpers run to the next
unresolved input or architecture operation.

The independent-C checkpoint contains only its own saved RAM, known CPU
state, key bank and original MMU control context. It restores a fresh
software CPU from those C outputs, maps the same physical image and checks
every actual PAuth fetch against its own produced translation tables.
Consumer Bus callbacks operate on that same C backing. This avoids rerunning
the raw producer chain or the 34,798 reserves. The original separately
resumes only its own CPU/RAM/keys. No function-ABI rows, query globals,
register assignments or raw memory declarations are installed at either
consumer boundary.

Phase `LDSETL` uses the existing explicit single-PE synchronous Normal RAM
release-atomic domain. Other new barriers remain strict. Each small stage
saves its own complete frame/RAM/keys, ordered accesses, VA/PA paths and
architecture events; comparisons include all known outputs, strict/pending
state and actual Q0 producer reads. Large ancestor journals are referenced
through their passed result rather than copied into these new files.

Evidence is under G-backed `Q/sptm-main-source-regions`. Its compact
`own-C-predecessor.json.gz` is derived exclusively from the passed independent
C result; `predecessor.json` records both independent lineages and zero old
guest/C producer reexecution.

The next unresolved operation is **`89384 DSB ISHST`**, raw word
`D5033A9F`, before execution. The existing switch C consumer already names
the following `89388 DSB ISH` and `8938C MRS TTBR0_EL1`; continuing requires
an explicit completion policy for these barriers while retaining the own
software CPU's actual current TTBR context. No DT property is missing at
this boundary.
