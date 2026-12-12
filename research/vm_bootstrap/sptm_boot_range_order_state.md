# Range/order continuation state

The additive API is:

```c
vm_sptm_boot_range_order_state_at_reference(bus, image_base, entry,
    x, input_known_mask, sp, return_pc, profile, invoke, opaque,
    state, result);
```

`state` is `sptm_boot_range_order_state { mapper_word x[31],sp,pc,known_mask; }`. Existing Result layout and both existing entry signatures remain unchanged. The old `_at_reference` delegates with a NULL state pointer. The state path adds no public memory access or callee service.

## Actual produced values

After successful73914 validation, the real73A74/78/7C/80 instructions also execute on the final accepted row. The implementation retains their existing loaded/arithmetic values:

| Register | Production at73B4C |
| --- | --- |
| X19 | last otherwise-unused73A80 load, from base+58800 |
| X22 | last accepted property's original name pointer |
| X23 | last accepted property's unsigned end |
| X24 | 16, after final73A7C increment |
| X25 | C30 optional mask |
| X26 | base+58810, after final post-index load |
| X27 | C30>>15 =0, last iteration's shift |
| X20/X21/X28/X29 | actual preserved input, known only if input_known_mask supplies its bit |

X19/X22..X27 are newly defined. The four preserved bits propagate from input_known_mask. With all declared inputs known, exactlyX19..X29 are exported. SP is unchanged and PC is the internal73B4C boundary. Volatile outputsX0..X18/X30, NZCV and SIMD are unknown. Strict or fixup-only stops leave known_mask0. `result.returned` stays0 at this internal main boundary.

## New evidence

`Q/sptm-boot-range-order-state/C-state-v1/checks.json` records **PASS_SPTM_RANGE_ORDER_CONTINUATION_STATE**:

- One new successful original scope,12,996 words, reaches actual`FFFFFE00186F7B4C` with no strict stop.
- 2,598 complete ordered public accesses and their VA/PA walks,438 actual PAuth actions, standard keys and all316,492 mutable physical bytes agree with independent C.
- All11 exported GPRsX19..X29 and SP/PC equal the real original end Frame. In this target X19's real final loaded word is0; the implementation reads it rather than installing0.
- Actual guards accept14 pairs and skip exactly2 explicit sentinel pairs.

The fresh raw73914 software control supplies AuxKC-ro/AuxKC-rx=(-1,-1) and changes only its raw TrustCache length from sourceF600 to allocation10000. The source plan remains unchanged. These are explicit controls; source-loader defaults and native loader state remain separate inputs.

The existing actual-MMU/full438 ancestor and identical workspace original are reused by complete word/CPU/ordered-read/VA-PA proof. No old guest scopes execute again. C independently reconstructs MMU, PAuth keys, full438 and workspace, then computes the new successful validator and state. The original target is saved before C. Source21 missing-Aux and A00-gap original cases were not run again.

Run from the repository with the existing WSL venv:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_range_order_state_check.py
```

The G-backed Q junction contains raw input, original target/binding, read proofs, C source snapshots/build/output and full difference. The enclosing same-main successful-control composition is a separate caller; this check retains its declared function-ABI provenance.
