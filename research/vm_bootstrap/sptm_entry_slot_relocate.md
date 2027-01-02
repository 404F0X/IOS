# Post-switch pointer publication and second device-tree initialization

The disjoint physical-entry run resumes both recipients from their own
`Q/sptm-entry-slot-context` snapshots at image offset `893C4`. The SPTM
image is shared between 21G101 and 21G93 in the project's build comparison.
This run uses the existing software BootArgs tail and analysis tree.

| Scope | Original instructions executed by Unicorn | Software instructions | Reads | Writes | Exit |
| --- | ---: | ---: | ---: | ---: | --- |
| Local completion, ISB, NOP and pointer publication | 399 | 1 | 89 | 8 | 896A8 |
| BL, second DT initialization and authenticated return | 954 | 0 | 220 | 108 | 896AC |

## Local completion

Unicorn 2.1.4 raises an exception for `D503363F`. Clang 18.1.3 assembled
`dsb nshnxs` with AArch64 +xs as `3f 36 03 d5`. The public XNU baseline
`xnu-10063.141.1/osfmk/arm64/tlb.h:61` also pairs this form with ISB
in the FEAT_XS path of `sync_tlb_flush_local()`.

Each side restores its own CPU and RAM. A shared completion provider checks
the instruction under the installed TTBR1, the two preceding DSB epochs,
both root loads and the current bank, the prior VMALLE1 event and the strict
probe PC. In this single-PE synchronous Normal RAM model all accesses have
already completed. The event advances local completion to epoch 3 with
2,579,156 public accesses, 854,310 writes and one local invalidation complete.
The next ISB runs on the restored CPU. The software boundary assumes FEAT_XS
and excludes hardware timing, device access, asynchronous observers and other
PEs. Negative controls remove the issue count or event, add another PE or
select asynchronous completion. All four remain at the boundary.

## Pointer publication

The current phase is `17B`. Each of seven LDAPR observations selects a search
through the 24-byte region rows. The C implementation computes the destination
from the offset into the matching physical interval. Each recipient independently
walks its new root for all seven results, including in-page offsets.

| Global offset | Published VA | Resolved PA or relationship |
| --- | --- | --- |
| 594E0 | FFFFFE003E004000 | 3009080000 |
| 594D0 | FFFFFE00186A4000 | 30086A4000 |
| 5B820 | FFFFFE0039608000 | 30058F4000 |
| 594E8 | FFFFFE0039608008 | 30058F4008 |
| 59AF0 | FFFFFE0039608010 | 30058F4010 |
| 582B8 | FFFFFE001863C000 | 300863C000 |
| 59250 | FFFFFE003960C000 | 30058F8000 |
| 59218 | FFFFFE0039644000 | 59250 value plus 38000 |

The last store preserves the original interval length. Coverage here is the
region path. The alternate affine path and unsuccessful lookup stops in the C
implementation have static instruction coverage only.

## Second DT call

Both recipients execute the BL at `896A8` with their current SP. The C side
uses the existing profile 8 initializer and its directory implementation.
The root field points to `FFFFFE001863C000`, its declared length is `4C000`,
and the lookup publishes node `FFFFFE001863C1E0`. The phase update reads
`17B`, ORs in 4 and publishes `17F`. All 34 PACIBSP/RETAB events agree.
The original and C agree on ordered accesses, translations, SP, NZCV, known
GPRs (mask `7FF80701`) and 1,040,338 mutable bytes including the stack.
The full original frame and the C known-register mask are carried separately.
The next instruction at `896AC` reads MPIDR_EL1.

Run `sptm_entry_slot_relocate_check.py` then `sptm_entry_slot_dt_check.py`
in the project WSL environment. The checkpoints and summaries live under
`Q/sptm-entry-slot-relocate/{C-v1,dt/C-v1}/checks.json`. Each stage saves
its original before the C comparison. Use a fresh output directory for a
changed input, implementation or scope.
