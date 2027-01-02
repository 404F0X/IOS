# Actual small-array qsort closure

`sptm_qsort.c` implements real `6D014→6D01C` qsort for the small-array
branch (`count<=7`), its `6D77C` insertion helper, checked `6DB0C` row swap
and the real `88750` descending unsigned32-page comparator. All transfers
use original PCs, including private stack, the canary cell `S+FB40`, the
triples `{current,upper,lower}`, swap-loop bounds and PAC/return instructions.
The implementation is structured insertion sort with explicit register
outputs; it contains no instruction interpreter or PC0 semantic sort.

The fixed `sptm_qsort.h` API consumes and returns
`x[31],known_mask,sp,nzcv,sp_known,nzcv_known`. Unknown input registers remain
unknown until produced; saving an unknown register stops at its actual
store PC. Vector state is not exported by the API. The tested closure leaves
SIMD unchanged, and the checker compares every vector register as well.

Architecture actions use each live recipient's own independently produced
keys: 17 PACIBSP, 18 RETAB, and 23 BLRAA. For action23, operand is the signed
X8 target and initial `*out` is X17 (`E4FE`). The actual `6D838` BLRAA executes
on the software CPU and returns its authenticated branch PC; after a
successful action C records `LR=6D83C` and directly runs the bound comparator.
The callback also records the original CPU's actual LR for comparison.
Unknown BLRAA domain stops before that instruction; no comparator result is
supplied by a successful service callback.

The main and insertion frames are `340` and `C0` bytes respectively. Both
canary comparisons and all callee-save restores execute through the Bus.
The scalar swap retains all24 bytes including row padding/tags. The existing
profile7 Apple Libc semantic sort is a separate unchanged component.

## Precisely bounded larger paths

Counts8..40 execute the real median-of-three setup and retain pending
`6D23C→6D934`, return PC `6D240`, arguments maskF and the X8 result-structure
pointer in State. The separately verified `sptm_qsort_median.c` implements the
median helper; this small-array component keeps that caller pending until the
large-array continuation is connected. Large-array partitioning is pending.
Counts>=41 stop at `6D0FC` before the ninther setup. Failed checked-pointer
branches retain the unimplemented BRK boundaries `6D92C`/`6DBE8`. Canary
failure retains its real `6DD18` dependency. Profile8 is the supported profile.

## Independent raw-ABI experiment

The new G-backed directory is `Q/sptm-qsort-relocated`. Inputs contain raw
unsorted24-byte rows and raw private stack on the existing actual-MMU/full438
software ancestor. Each original first executes real `88684..88694` ADR/MOV/
PACIA words; a declared function-ABI join puts that produced pointer in X3
and enters qsort. Independently, the C harness runs the same typed four-word
pointer producer through its own real action21 PACIA, then calls qsort C.
No signed pointer, PAuth key, target Frame or completed row is imported.
Canary bytes come from the recipient's existing raw loader/image backing.

All targets were retained before C. `checks.json` and `C-v1/checks.json`
report `PASS_SPTM_QSORT_RELOCATED` for four new cases:

| Raw function ABI | Words including4-word signer | Accesses | Applicable RAM | PAuth | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| Three pages2,1,5 | 345 | 154 | 85716B | 8 | Pages5,2,1;3 comparisons,2 swaps; return89098 |
| Count0 | 128 | 84 | 85668B | 5 | Return89098; zero comparisons |
| Unknown BLRAA domain | 110 | 55 | 85716B | 3 | Strict3 at6D838, all partial stores retained |
| Count8 | 81 | 37 | 85836B | 2 | Actual6D934 median dependency |

Total664 new original words. The saved32234-word ancestor uses CPU/word/read
proof, with zero old guest scopes executed again. Every ordered VA/PA access,
all applicable physical RAM including private stack, actual PAuth events and
keys, strict/pending state, all defined GPR/SP/NZCV and SIMD match. Successful
callee services and semantic sort are zero. Source receipts and per-case
target/input/C/difference records are retained in the output directory.

## Same-recipient integration

The checker exports `fixture/declare_inputs/abi/bind/build` plus:

* `original(c,parent,out,resume=target)` resumes the original target's own
  Frame/overlays. It neither declares raw input again nor re-signs a pointer.
  Status0/4 checkpoints continue from their actual stopped Frame. It retains
  `c.helper_abi.ret` unless an explicit `qsort_return_pc` is present.
* `rawcall(lib,h,state=regions_state,base=B,entry=B+6D014,ret=callerLR)` uses
  the C caller's produced State directly, without signing or memory setup.
* `extra_action(kind,pc,operand,out,h)` implements action23 through the actual
  software CPU. `c.qsort_BLRAA_known=True` explicitly enables this domain;
  omitted/false remains strict. Action21/22 can use the regions adapter.
* `reference(lib,c,stages,out,continuation=None)` independently rebuilds the
  ancestor and signs the fixture comparator. After saving its own snapshot,
  an optional continuation receives the same context with
  `qsort_result/qsort_state`.

Run from R in WSL:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_qsort_relocated_check.py
```

The module builds with `-Wall -Wextra -Werror`. These are explicit raw
function-ABI cases; root owns the continuous layout→regions→qsort connection.
