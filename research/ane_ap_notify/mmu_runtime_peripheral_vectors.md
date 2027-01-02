# Peripheral SIMD binding

The existing SIMD generator in `mmu_runtime_cache.build` now handles these
newly bound T8132 ANE instructions:

| PC / original bytes | Instruction | C semantics |
| --- | --- | --- |
| `98380 / 00543f0f` | `shl v0.2s,v0.2s,#31` | Two independent unsigned 32-bit lane shifts, truncated to 32 bits |
| `9838c / 00a8a00e` | `cmlt v0.2s,v0.2s,#0` | Each signed-negative 32-bit lane becomes `ffffffff`, other lanes become `0` |
| `98398 / 401c612e` | `bsl v0.8b,v2.8b,v1.8b` | Old destination is mask: `(mask & left) | (~mask & right)` |

Each instruction clears destination bits `[127:64]`. Lane inputs/old mask are
read before their corresponding result store; all source/destination alias
combinations in scope retain original values. The SHL branch supports valid
`.2s` immediates `0..31`; the other two branches support the displayed vector
arrangements and the CMLT immediate `0`.

`mmu_runtime_peripheral_vectors_check.py` extracts the actual production
builder loop through its existing source hook and compiles only the new
instruction bodies. It first saves the C target in
`Q/ane-mmu-peripheral-vectors/generated-target.json`, then compares those
outputs with original AArch64 words executed by Unicorn. Explicit finite
function inputs include 32 vector registers and SIMD-enabled CPACR; these are
instruction tests, not observations of native hardware.

`checks.json` reports **49 cases / 51 new original instructions PASS**,
including the actual three-instruction dataflow; SHL boundary shifts
`0/1/31`; CMLT zero/positive/negative limits; BSL zero/full/mixed masks;
same-register sources/destinations; and register 31. All 32 complete vector
registers match, so upper-half zeroing and unchanged registers are compared.
Parent guest and existing cache cases executed: **0**.

The first checker attempt saved the complete generated target, then hit a
Python `bytearray`/Unicorn `mem_write` host type mismatch before executing an
original instruction. The corrected checker consumed that saved target with
`--resume`; it did not regenerate the C outputs.

Fresh run command (requires a fresh output directory):

```text
python -B research/ane_ap_notify/mmu_runtime_peripheral_vectors_check.py
```

The main peripheral builder can now rebind `98124..98480`; its saved runtime
Frame is handled by the main worker.
