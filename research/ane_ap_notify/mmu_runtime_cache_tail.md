# CTR tail, retained MMU context and original VM inventory

This continues the same reset/MMU/runtime machine from the parent's strict
`94ba8 MRS X8,CTR_EL0` Frame. Execution requires an explicit `--ctr-el0`
argument. The completed branch uses **0x80040004**, a non-native software
profile with 64-byte D/I minimum lines, matching the parent's nonzero L1
geometry. The native-unknown CTR checkpoint remains linked in `source.json`.

Three new stages execute and are stored before independent checks:

| Saved stage | Original instructions | Produced state |
| --- | ---: | --- |
| `actual-CTR-cache-capacity` | 33 | Original scalar tail writes 64B D/I minima and capacity 32768 at d9d68 |
| `actual-runtime-MMU-context-adoption` | 77 | Original MMU-on/range1 branch publishes the 50bf08 context and calls 9d770 |
| `actual-runtime-next-dependency` | 90280 | Original 9d770/9db10 produce all 8192 VM inventory links, then stop on CurrentEL |

The capacity comes from original `94c04 MUL W13,W14,W13` and `94c08 MUL
W12,W13,W12`: 128 sets × 4 ways × 64 bytes, with actual 32-bit multiplication
semantics. The earlier `94bd0` read consumes the already retained unpatched
image value at `da91b` (zero). No loader override is supplied by this batch.

The original MMU-on branch consumes the existing SCTLR/TCR bank, retained
root-view register and image boot parameters. It publishes context fields:

- `50bf08`: arena VA f8000; `+8`: retained arena-page count.
- `+18`: original recursive root-view VA **fe1fc3f80**, with level shift36.
- `+28`: base page0 and range count4000000 pages.

The context root-view value is a software VA. The architectural TTBR0 remains
the reset-produced **f7f80 PA**; SCTLR/TCR/TTBR banks and all 32 KiB bootstrap
tables retain their actual parent contents. No AT/PAR input is introduced.

The original `9db10` consumes count8192 at d9930 and the same-image BSS pool
pointer at d9938. `9db6c` writes each 40-byte node's `+18` free link, and
`9db70` publishes each new head at **50aad0**. The node storage is
`[4b8568,508568)` in the already cleared BSS; the final head is **508540**.
The actual outer initialization status at 50aae0 is1. Its recursive call
observes that status and returns through its actual canary check; the guard
bytes come from the parent's copied cold DATA. No new guard value or backing
is admitted. The outer initialization remains in progress at the CPU stop.

Result: **90390 new original instructions**, parent-cache prefix replay0,
new RAM input bytes0. Each stage passes Unicorn comparison of all GPR/SIMD,
SP/PC/NZCV, complete physical RAM and ordered committed writes. Independent C
models the scalar tail, MMU context adoption, 8192-node free-chain production,
nested initialization, register-save stack writes and range checks. It emits
virtual writes, which the checker translates through the retained target
tables, and compares complete RAM plus every GPR/SP/PC/NZCV. The last C model
produces 16429 write transactions. Unsupported cache/TLB maintenance is a
strict architectural stop, rather than a NOP.

The exact next dependency is **PC94754, word484238d5, error3,
detail d5384248: MRS X8,CurrentEL**. The actual path is
`94fc4→9d770→9db10→9d520→94754`; both original range checks have returned.
Final SP=ea800, FP=ea840 and LR=9d578. CurrentEL is absent; no new CPU/thread
profile is inferred from earlier system-register usage. Heap allocation,
configuration construction and first-thread publication remain ahead.

Run from IOS using the existing WSL venv:

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_cache_tail.py --ctr-el0 0x80040004
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_cache_tail_check.py
```

Artifacts: `Q/ane-mmu-runtime-cache-tail/checks.json`,
`independent-checks.json`, three saved targets, cached per-stage original-word
oracles/PCs, and the exact generated source words/map. C builds with
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.

`restore_checkpoint(payload, artifact_root, directory, stage=None)` returns
`(saved,bus,architecture,frame,native)` without guest execution. The default
restores CurrentEL's strict Frame. Each table's saved stage name restores its
specific state with the same physical RAM, stack, table bank and profiles.
