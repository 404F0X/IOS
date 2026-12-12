# Relocated post-CTRR descriptor and layout dispatch

`vm_sptm_boot_post_ctrr_at_reference(bus,image_base,entry,x,sp,ret,profile,invoke,opaque,result)` now executes the existing74EFC algorithm with an explicit image base and profile8. Both883D4 calls use `vm_sptm_boot_descriptor_at_reference`; the required TXM-ro query uses `vm_sptm_debug_header_at_reference`. Original descriptor/query bodies execute their real PACIBSP/RETAB through the existing architecture callbacks. The linked-base/profile7 API remains available and Result layout is unchanged.

## New result

`Q/sptm-boot-post-ctrr-relocated/C-relocated-v1/checks.json` reports **PASS_SPTM_BOOT_POST_CTRR_RELOCATED**:

| Raw function ABI | New original words | Ordered accesses | Actual PAuth events | Mutable physical bytes | Actual pending call |
| --- | ---: | ---: | ---: | ---: | --- |
| phase5 | 298 | 102 | 12 | 88,373 | `74F8C ->88770`, argument maskF, return74F90 |
| phase13, old bit3 already set | 303 | 101 | 12 | 88,373 | `74B18 ->94A84`, argument mask1 |

Both cases match every ordered access value, VA/PA translation path, signed-LR/private-stack byte, all mutable physical overlays, real PAuth event, standard key value and exact strict/pending ABI. Original targets were saved before independent C execution. Total new original words:601; old guest scopes executed again:0. The existing32,234-word actual-MMU/full438 original ancestor is reused by its established complete proofs. C recomputes its own ancestor from raw inputs.

The explicit raw inputs are the four copied BootArgs fields, source21 analysis query node/wrapper, phase/count, all caller registers/SP, raw descriptor slots, firstAvail storage and private stack. No CTRR producer Frame, foreign Bus RAM or completed descriptor is imported. Native copied BootArgs/caller and actual CTRR-to-post continuity remain separate upstream inputs.

## Actual products

The software fields are virtBase`FFFFFE0010000000`, physBase`3000000000`, memSize`10000000`, topOfKernelData`3000100000`. Count starts0. The real74F0C store publishes firstAvail`3000100000`; descriptor publication produces:

| Original name | Kind | Physical base | Pages | Flags |
| --- | ---: | --- | ---: | ---: |
| AVAILABLE | 0 | 3000100000 | 3FC0 | 0 |
| PHYS_SLIDE | 11 | 3000000000 | 800 | 0 |

Count reaches2. Actual aligned LDSETL74F78 reads and writes the phase on the serialized single-PE Normal-RAM ABI:5 becomes13;13 remains13 before taking the bit3 diagnostic. Both descriptors and this committed atomic write survive that diagnostic. Its24 escaped stack bytes are included in the complete RAM comparison.

The positive caller reads its own four layout arguments `(virtBase,physBase,firstAvail,memSize)` and stops at the real BL88770. The callee stays pending; no successful layout service replaces it.

Run from the repository using the existing WSL venv:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_post_ctrr_relocated_check.py
```

The G-backed Q directory retains raw inputs, original bindings/targets, independent C snapshots/build/results and full differences. Existing range/shared helper files were not changed by this scope.
