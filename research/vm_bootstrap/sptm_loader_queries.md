# Source loader prefix to real SPTM required queries

`sptm_loader_queries_check.py` serializes every committed `memory_map` pair from the complete source-derived loader plan into one raw ADT memory-map node using `secure_dt_check.encode_node`. It executes original `72858` required queries through `726A0` and the original strcmp, and independently calls the existing `vm_sptm_debug_header_reference` from the same source-plan serialization. No C implementation is added.

The input is `Q/sptm-loader-plan/large-prefix.json`, schema `allocation_abi`, complete `rows` with source descriptors, and `memory_map: {name: [PA, length]}`. The producer stops at missing RTBuddySeg. Its DeviceTree row is a reservation; final boot DT bytes and late fields have not been published. This consumer's raw ADT is an explicit analysis-function ABI representing that committed prefix object. Its two node/wrapper globals, region bounds and private stack are fresh software query inputs. They are not native BootArgs or a final loader DT publication.

The Bus contains only that node, wrapper, explicit pointer inputs, private stack and actual immutable firmware strings/strcmp data. It does not call the historical debug fixture/declaration or provide historical physical values, translation rows, debug-header outputs, Args or CPU state. Query names are the actual firmware literals: SPTM-ro `S+66EC`, BootKC-ro `S+66F4`, TXM-ro `S+66FE` and RTBuddySeg `S+69E4`. The latter missing-property path must reach actual `72904 -> 94A44` with its escaped 24-byte diagnostic argument area.

Three successful queries verify the returned raw 16-byte property payload against the committed source-plan PA and full length. `LoaderBacking(plan).read(PA,32)` supplies small source-byte receipts for those returned ranges; backing implementation validation is a separate producer check. The query target and C receive independently serialized raw inputs. Target Frames, returned pointers and completed target RAM are never used to construct C inputs.

Exports: `Result` (the existing debug-header result ABI), `bind(k)`, `plan_properties(plan)`, `fixture(plan,k)`, `abi(c,name)`, `cases(plan,k)`, `reference(lib,c)`, `build(out)`, and `source_samples(plan)`. Build links only the unchanged `sptm_debug_header.c`, with `-Wall -Wextra -Werror`. The original uses the existing strict original-word query oracle and the profile7 opaque/inactive-PAuth software ABI. Private callee stack is excluded except escaping diagnostic slots; public accesses are compared in 8-byte beats, with full applicable RAM, return/pending arguments, strict location and architecture events.

Evidence is under `Q/sptm-loader-queries`: `experiment.json`, the complete `plan.json.gz`, `inputs.json.gz`, four original targets saved before C, the reference directory and `source-ro-samples.json`. Cached targets and C results are retained; a changed plan requires a new output directory and a changed C requires a new reference name.

`checks.json` and `C/checks.json` report `PASS_SOURCE_LOADER_REQUIRED_QUERIES`, four cases and 2911 newly executed original words. All 21 committed fields are retained in the 1148-byte raw node. Ordered public 8-byte beats are 114/100/28/170 for SPTM-ro/BootKC-ro/TXM-ro/RTBuddySeg, respectively. Applicable RAM is 1456 bytes for normal returns and 1480 bytes when the 24-byte diagnostic area escapes; every byte and ordered access matches C. Architecture events are empty and successful callee services are zero.

The actual returned payloads are SPTM-ro `(0x3008688000, 0x5C000)`, BootKC-ro `(0x3004974000, 0xF80000)` and TXM-ro `(0x3002000000, 0x14000)`, equal to the source plan's full committed ranges. The source samples contain 32 bytes from each returned physical range, beginning with its actual Mach-O header. Missing RTBuddySeg stops at `94A44`, actual call PC `72904`, LR `72908`, with the original format/function/query-name arguments retained in the escaped stack. C independently reserializes the complete source-prefix fields before executing each query.

```
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_loader_queries_check.py --plan ../../sptm-loader-plan/large-prefix.json
```

The next unresolved producer input is RTBuddySeg. `890A8` PA-to-VA translation and TTBR operations require matching page tables for this new loader domain and are outside this seam.

The RTBuddySeg call in this check is a negative control of the generic
**required-query helper**. The actual main caller queries RTBuddySeg at74690
through optional726A0 and skips an absent property. SEPFW/preoslog behave
similarly. Their real descriptor paths are implemented separately in
`sptm_optional_blobs.c`; this helper control must not be read as evidence that
the target requires RTBuddySeg. The pinned m1n1 loader independently lists
these three runtime copies unconditionally, so its prefix still stops there.
