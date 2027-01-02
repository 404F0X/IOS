# Relocated active-layout switch prefix

`vm_sptm_boot_switch_state_at_reference(bus, image_base, entry, input_state,
profile, invoke, opaque, result, output_state)` consumes the live88770 outer
frame at89098. The fixed header uses `sptm_boot_allocate_state`; no ABI or
completed register frame is installed by the implementation. Profile8 forwards
real helper PACIBSP/RETAB through actions17/18. `returned` remains0 because this
is an active-frame continuation.

## Implemented behavior

- 89098 sets W8=0x100;8909C release LDSETL reads and writes the existing phase
  word, returning its old value in X8. Its action11 operand is0xF86832A8. The
  duplicate-bit branch reaches89BEC→89D10, publishes the real three diagnostic
  stack slots, and stops at89D28→94A84 with the original arguments.
- 890B0/89164/8920C call the existing real72858 required-property helper,
  including726A0 and6BE10/6DC94 string comparison. Every helper private-stack
  byte and actual signed LR is retained. The adapter captures the original
  outer RETAB operand without adding a PAuth operation; volatile CPU outputs
  not exported by the helper API become unknown in the returned state.
- Inline PA→VA loops consume the phase flag, countA5A58 and24-byte rowsA5A60.
  Missing regions stop at the actual8D558 call. The three image pointers are
  published bytewise in the original order at65010/65018/65020; header version3
  is written at65008.726A0 optional SPTMDebug lookup then publishes65028.
- The first default architecture frontier is89384 DSB ISHST.89388 DSB ISH and
  8938C MRS TTBR0 are also explicit actions (11/12); they need providers before
  the89394 read and893A4 pre-MSR boundary can be reached. A taken893A0 branch
  stops at the out-of-scope893A8 address. No TTBR write is implemented here.

The input fixture's `switch_atomic_domain` is independent of the existing
ancestor `barrier_domain`. It explicitly declares one PE, synchronous Normal
RAM, and no DMA/asynchronous observers; the original CPU executes the actual
LDSETL. LDAPR/read ordering is evaluated inside that serial software scope.
The default/native architecture domain remains unknown, and the DSB remains
strict even when this software release-atomic domain is admitted.

## New checks

Results: `Q/sptm-boot-switch-relocated/checks.json`, final independent reference
snapshot `C-v2/`. Q is a junction to the G-side result directory. The actual
M4/21G101 image words and bound address ranges are saved in each `source.json`.
Original target results were saved before independently running C.

| Raw active-frame scope | New words | Ordered accesses | PAuth | Exact stop |
| --- | ---: | ---: | ---: | --- |
| Explicit serial atomic; real source21 three RO properties; optional debug absent |1165|332|40|89384 DSB ISHST |
| Atomic domain missing |1|0|0|8909C LDSETL |
| Existing phase bit0x100 |12|5|0|89D28→94A84 diagnostic |

All three cases match all mutable physical RAM (including private helper
stacks), ordered public accesses, actual VA→PA walks, PAuth events/key banks,
strict stop, and every exported known GPR/SP/NZCV. The unknown atomic case
retires no RMW read/write. The diagnostic case retains the completed RMW.
Total1178 new original words; old passed guest scopes rerun0. Helper SIMD
clobbers are outside the fixed state API; no SIMD equivalence is claimed.

The raw phase, region rows, ADT query globals, and active caller frame are
explicit function-ABI inputs. The actual full438 fixups/MMU ancestors and keys
are independently produced on each side. This checker does not join main or
claim native loader layout/phase values.

Run from the repository with:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_switch_relocated_check.py --reference-name C-v2
```

The checker exports `bind`, `declare_inputs`, `abi`, `original`, `extra_action`,
`build`, `rawcall`, and `reference` for a later same-recipient join. C links only
`sptm_boot_switch.c` and the existing`sptm_debug_header.c`.


## Continuation guard and original-only resume

Entry requires `sp_known` and `required_mask=0x200000` (X21), since8909C uses
X21 as its real RMW address. A missing value stops status4 at89098 before any
RAM or architecture callback. X4 is not an entry requirement.
Before each real helper BL, the saved-register mask0x3FF80000 (X19..X29) must
be known:72858 stores incoming X19/X20/X29, and nested726A0 stores X21..X28.
A missing saved value stops at that actual BL before manufacturing stack data;
any already-retired outer RMW remains. Initial NZCV and X30 need no guard:
unknown NZCV is retained until actual comparisons, while BL defines X30.

`original(c,parent,out,resume=own_original)` resumes the original's own saved
Frame/overlays/keys and preserves prior trace/read evidence. It skips both
`declare_raw` and the raw caller-ABI override; `helper_abi.ret` is still the
stop boundary. In particular, a live node containing only BootKC-rs stays
unchanged and the real required-SPTM-ro diagnostic remains reachable.
The existing1178-word scopes were not rerun for this guard/resume extension.


## Required-helper partial CPU state

The actual72858 words establish SP−0x50 at7285C, FP=SP−0x10 at72868,
X19=name at7286C, and (after a nonzero node) X20=required at7287C.
Own diagnostics728E8/72904/72920 occur before the728D0 restoring epilogue.
The switch adapter reconstructs these actual frame fields, the diagnostic BL's
LR, and its defined arguments. X21..X28 retain the incoming values: either the
node-zero branch never enters726A0, or its restoring epilogue has completed
before72904/72920. For72904,728EC defines X8=6B5E and728A8's taken NE CCMP
provides flags from W20−0. For72920,72908 defines X9=6B5E; X8 and CMP flags use
the actual already-observed728C0 size read (no extra Bus read). Node-zero keeps
the incoming NZCV because that path contains no flag writer.

Other failures, including property-internal79418, invalidate X19..X30 and SP
instead of presenting the outer caller's registers as restored. Unproved
volatile registers stay unknown. This correction runs no old passed scope;
root's new same-layout missing-SPTM-ro continuation exercises72904 directly.
