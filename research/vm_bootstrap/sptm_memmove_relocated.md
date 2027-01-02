# Relocated SPTM memmove

The fixed M4/21G101 SPTM bytes at `6BB30..6BDFC` and `6DC28..6DC4C` execute under the existing real 16-KiB MMU and PAuth key state. The new independent C entry is `vm_sptm_memmove_at_reference` in `sptm_main_bootargs.c/.h`. This checker owns no C implementation.

## New result

`Q/sptm-memmove-relocated/mapped-dt/checks.json`: **PASS**, four raw function-ABI cases, 64 newly executed original words. `prefix-read-proof.json` and `full438-read-proof.json` reuse 32,234 ancestor words without executing those original guest scopes again. The C recipient independently rebuilds seed, tables, source control, PAuth, MMU and full438 before each new helper call.

| Raw call | Original words | Result |
| --- | ---: | --- |
| checked `6DC30`, 8 bytes | 22 | 8 bytes stored; authenticating return |
| veneer `6DC28`, 17 bytes | 26 | 17 bytes stored; authenticating return |
| direct `6BB30`, 17 bytes, only first 9 source bytes known | 13 | 8 bytes retired; next 8-byte read stops at `6BCD8`, first unknown PA `0x300863d009` |
| checked `6DC30`, 17 bytes, capacity16 | 3 | actual branch reaches `6DC4C`, no copy |

Every case compares all 31 explicitly supplied GPRs, all 32 SIMD registers, PC/SP/NZCV, ordered public accesses, each VA-to-PA walk, whole mutable physical overlays, exact strict boundary, standard keys and actual PACIBSP/RETAB events. The original and C inputs each declare their own raw source/destination bytes after their own ancestor. Raw blocks occupy explicitly selected reserved DeviceTree storage PA `0x300863d000` and `0x300863e000`; pointer arguments use the actual mapped high VAs. This is an explicit helper ABI, not a native loader publication.

The first fixture used low physical pointer arguments after the identity map was removed. Its original exception at `6BCD8` and input remain in `Q/sptm-memmove-relocated/checked-8-byte/` and root `inputs.json.gz`. The fresh corrected scope is `mapped-dt`; no failed result was overwritten.

## Reusable helper harness

`bind(c)` binds helper ranges to actual source-backed firmware. `original(c,parent,out,bind_fn=...)` resumes the original's own saved ancestor. `live_context(ctx,c,bind_fn=...,extra_action=...)` adds a PC-aware helper Bus to the independently recomputed C ancestor. `finish(h,result)` serializes that recipient. `reference(lib,c,stages,out,call=...,bind_fn=...,extra_action=...)` runs the independent ancestor then a supplied C helper invocation.

Inputs: `helper_abi={entry,ret,x:{register_index:value},q:512_byte_hex,nzcv:four_bits,sp:optional}` and `helper_blocks=[{address:physical_address,data:hex}]`. Optional `helper_ranges` supplies offset intervals. SP inherits the respective independently produced ancestor when absent. `helper_action_kinds` can select the target helper's public event number for RETAB. Missing actions remain strict; `extra_action(kind,pc,operand,out,h)` is an explicit architecture extension point.

Memory hooks use before-instruction base registers for pre/post-index operations, handle FP/LR aliases and literal LDR, and prove CPU-reported PA against the current recipient's tables. Only physical CPU pages are mapped. Profile8 actions16/17 and18/19 execute original PAuth instructions with each recipient's own real key registers.

Command (WSL repository cwd):

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_memmove_relocated_check.py
```

The checked-failure callee beginning `6DC4C`, overlapping/backward copies and copies at least4096 bytes retain their existing implementation boundaries. Native raw caller inputs and native final DeviceTree remain external dependencies.
