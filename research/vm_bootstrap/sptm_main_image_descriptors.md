# Actual main image, optional and runtime descriptors

`sptm_main_image_descriptors_check.py` continues the real main constructor from
its own workspace through all16 range checks and the image/optional/runtime
descriptor producers. Every join retains its own RAM, page tables, PAuth keys,
SP and defined callee-saved registers. Query globals and completed rows are
not installed at the joins.

This is a separate, explicitly declared raw software-input case. The original
source21 missing-Aux and TrustCache-gap evidence remains unchanged. Before
either original or independent C whole-ADT publication, this case adds:

| Raw caller property | Value and provenance |
| --- | --- |
| AuxKC-ro/rx | explicit disabled pair UINT64_MAX/UINT64_MAX |
| TrustCache | same source21 PA, explicit allocation-sized length10000 |
| BootArgs | address of the existing software BootArgs writer, reservation4000 |

The original source21 plan is retained. TrustCache's A00 padding bytes remain
unknown in `LoaderBacking`; changing this range declaration does not fill
them. The BootArgs writer still supplies only its own known bytes. These
controls describe the software caller, with native admission false.

The new original producers are saved under
`Q/sptm-main-image-descriptors`: raw input, DT/header/entropy lineage, actual
workspace, full range validation and the32297-word descriptor continuation.
The latter really reaches `FFFFFE00186F8D38` and captures CPU seams at74664
and74A6C. Source instruction words are bound to the actual loader's SPTM PA.
The independent C comparison consumes the raw case and redoes all producers
on its own backing. Complete ordered accesses, VA/PA walks, signed-LR helper
stacks, all physical overlays and defined seam/final CPU state are compared.

## Produced record layout

The SPTM inventory count is the u32 at `base+A5410`; records begin at
`base+A5418` with stride40. The actual stores define these fields:

| Record offset | Field |
| --- | --- |
| 00 | u64 pointer to image-name string |
| 08 | u8 kind |
| 10 | u64 physical start |
| 20 | u32 number of16KiB pages |
| 24 | u8 flags |

Offsets in this table are hexadecimal. `descriptor_products(c,overlays)`
exports those fields, the actual raw40 bytes and the derived end address.
It leaves other bytes unnamed. `C-v1/descriptor-products.json` is the
read-only export of the produced C inventory for subsequent consumers.

The complete C chain uses explicit-base/profile8 entry points for range,
image,883D4, six optional blobs and the BootArgs/two runtime optional blobs.
Their State APIs keep caller-saved unknown values outside their masks.
No SIMD result is inferred.

The complete comparison passed:32297 new original words,5824 ordered
accesses,1104 PAuth events and320213 mutable physical bytes. The image
producer appended19 rows; six absent optional blobs appended zero; the
runtime producer appended BootArgs, leaving20 rows. Both intermediate
known-register seams and final GPR/SP/NZCV state match the original CPU.
The actual BootKC-bx kind is6 in this main caller; the separate older
function-ABI case used a different caller input.

Run with the existing Docker-isolated WSL researcher venv:

```
python -u -B research/vm_bootstrap/sptm_main_image_descriptors_check.py
```

`--prepare-only` saves the new original scopes before C. Saved original/C
results are reused; changed C requires a fresh `--reference-name`.
