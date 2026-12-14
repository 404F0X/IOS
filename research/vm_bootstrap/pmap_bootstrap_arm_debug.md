# CPU6 VM debug link and image-range continuation

The AP continuation keeps its saved CPU6 `arm_vm_init` frame at SP7E7E40.
The preceding 47-word suffix stopped at 81510E8 while reading VA10/8B:
the SPTMArgs carrier at K+79D8E68 had a zero `debug_header` at +60.
Here K=FFFFFE0000000000. Each actor retains its own stack, signed LR,
register origins, SIMD and symbolic RAM tags.

## Producer and explicit bridge

The current physical SPTM main produced the DEBG/version2 table at
VA FFFFFE00186E9000 / PA30086E9000. Its count is 3, with SPTM, BootKC and
TXM header pointers. `sptm_debug_publication.c` executes the three actual
75E6C..75E78 instructions against each actor's own physical RAM and roots;
STR75E74 writes the pointer to Args+60. ADR75E40 supplies the static Args
address. This is an explicit constructor-fragment ABI fork of main at
74F90, with `actual_main=false`.

`pmap_bootstrap_arm_debug_check.py` projects the generated link, table and
full SPTM/TXM load commands into the AP sparse-VA function domain. Each
actor reads its own publisher and translation roots; `projection-source.json`
records the VA, PA, translation path, read-only bytes and source paths.
Only the generated +60 field enters the AP software-input Args source at
K+9A01000. The original 8B memcpy at 7FC0A50 copies it into the AP carrier.
Other Args fields keep their existing component-input provenance.

This explicit data projection still needs native AP page-table mappings
and a continuously executed guarded SPTM constructor.

## Executed consumer

The checker uses the saved strict pre-instruction frame: the failed
Unicorn LDR had clobbered destination X19 in its terminal frame. Only the
two dependency loads at 81510E0/81510E4 repeat before LDR81510E8; the
preceding suffix's other 44 words are reused.

| New stage | Original words | Ordered accesses | End |
| --- | ---: | ---: | --- |
| Copy generated +60 link | 20 | 6 | Real memcpy return |
| Parse SPTM/TXM images and prepare pmap call | 441 | 134 | 8141ACC |

Independent typed C matches ordered accesses, known CPU/SP/NZCV, SIMD and
all 458628 applicable RAM bytes, including 80 inherited symbolic bytes.

| Image | Start | End |
| --- | --- | --- |
| SPTM | FFFFFE0018688000 | FFFFFE0018748000 |
| TXM | FFFFFE0028688000 | FFFFFE00286E8000 |

The actual BL8151294 reaches `pmap_bootstrap` at K+8141ACC with
X0=FFFFFE0042000000, X30=K+8151298 and the same SP7E7E40. This stage ends
before the callee executes; its continuation is saved separately.

Outputs are under
`Q/pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection/arm-init/layout/debug/{copy-pre-fault,images,C-v1}`.
Run `pmap_bootstrap_arm_debug_check.py` using the established WSL Python;
saved passing stages are reused. `native_boot_admission=false` records the
current software component domain.
