# Runtime cache geometry on the reset-produced MMU

This continues the saved `mmu_runtime_data` machine at original
`94ac0 MRS X26,CLIDR_EL1`. Its native-unknown Frame stays preserved. The new
inputs are explicitly non-native software CPU values, with no CLI defaults:

```text
--clidr-el1 0x09000004 --ccsidr 0=0xfe01a
```

This profile has a nonzero unified L1: 128 sets, four ways and 64-byte lines;
LoC and LoUU are one. Its values are chosen software inputs, rather than
measurements of the ANE CPU. Target instructions select CCSIDR bank0 by
writing CSSELR_EL1. A missing bank stops; selecting a different bank never
reuses bank0 implicitly.

The original sequence completes two stages:

- **114 instructions:** the real CLIDR SIMD shifts publish LoC/LoUU; original
  memset clears three data descriptors and one instruction descriptor. The
  first `95904 MRS CCSIDR_EL1` stops with its selected bank still missing.
- **50 instructions:** the explicitly supplied bank permits both actual
  CCSIDR reads, which produce the descriptor. The original three-level loop
  completes and stops at **`94ba8 MRS CTR_EL0`**, whose input remains unknown.

The table begins at `d9d68` and spans the 92 bytes touched by this initializer.
It contains the maintenance threshold, LoC/LoUU, minimum line fields, maximum
data line size, three 16-byte data descriptors and a 16-byte L1 instruction
descriptor. Each descriptor stores a reserved zero word, sets, ways and line
bytes. The target decodes the legacy CCSIDR fields:

```text
sets       = ((CCSIDR >> 13) & 0x7fff) + 1
ways       = ((CCSIDR >>  3) & 0x03ff) + 1
line_bytes = 16 << (CCSIDR & 7)
```

The generated Native map needed support for the original 8B vector AND and
2S DUP/MOVI/USHL/ADD forms. Its local emitter implements lane widths, signed
8-bit USHL counts and zeroing of the upper half. It leaves the original words
and decoded operands intact. The initial unsupported-emitter preflights
executed zero guest instructions.

Both target stages are durable before checking. Unicorn executes their
original ordinary instructions and compares all GPRs, SIMD registers,
SP/PC/NZCV, complete physical RAM and ordered writes. The independent C model
compares the complete 92-byte structure and whole physical RAM, including
the last real memset caller's saved FP/LR. Updating that C stack expectation
consumed the saved targets and oracle; it repeated no target execution.

`Q/ane-mmu-runtime-cache/checks.json` reports
`PASS_CACHE_GEOMETRY_NEXT_CTR_INPUT`, **164 new original instructions**.
Bootstrap tables, completed arena/BSS and MMIO inputs retain their parent
state. This window performs geometry initialization, with cache maintenance
still ahead. Parent guest replay is zero.

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/ane_ap_notify/mmu_runtime_cache.py \
  --clidr-el1 0x09000004 --ccsidr 0=0xfe01a
/home/researcher/apple-research/.venv/bin/python -B \
  research/ane_ap_notify/mmu_runtime_cache_check.py
```

The run command refuses to overwrite an existing first target. Checks use
cached original-word results. `restore_checkpoint(payload, artifact_root,
directory, stage=None)` restores the complete branch without guest execution;
stage names select either preserved strict CPU boundary.
