# Real median-of-three closure

`sptm_qsort_median.c` implements actual `6D934..6DB04` with the real leaf
helpers `6DBEC..6DC0C` and `88750` region comparator. X0/X1/X2 point to
three24-byte records `{current,upper,lower}`; X3 is the signed comparator,
and X8 is the hidden output-record address. The selected whole record is
copied by the original `6DAD4..6DAE4` reads/stores. The source uses the
original comparison branches and conditional selections, with their exact
unsigned32 page comparator and NZCV effects.

The private frame is0x70 bytes, with every callee-save and A-record pointer
spill observed through the Bus. PACIBSP17 signs the real input LR at
`6D934`; RETAB18 authenticates the LR restored from this recipient's stack
at `6DB04`. The leaf range-check helpers preserve their actual BL-produced
LR and return comparison flags. Every field access and partial write keeps
its original PC.

The fixed `sptm_qsort_median.h` API consumes/returns `sptm_qsort_state` and
`sptm_qsort_result`. It exports known GPR/SP/NZCV state and propagates caller
unknowns. `comparisons` counts real comparator calls, while `swaps` and
`sort_calls` remain zero. There is one supported profile, active-PAuth8.

## Authenticated comparator and strict boundaries

Action23 executes the actual `BLRAA X22,X17` at `6D9B4`, `6D9FC`, `6DA34`,
`6DA88` or `6DABC`. Operand is the signed X22 pointer, initial `*out` is
X17=`E4FE`, and the action returns the authenticated branch PC. C then
records the real LR=`callPC+4` and directly executes the real `88750`
unsigned-page comparator through the Bus. No semantic comparator result or
successful callee service is supplied.

Unknown BLRAA domain remains status3 before its first instruction. Failed
range checks actually branch to the unimplemented `6DB08 BRK #5519`
boundary, retaining status4, active frame, flags and all earlier writes.
The BRK's trap behavior is outside this component's architecture contract.
Output storage stays raw A5 on these two tested strict paths.

## New raw-ABI evidence

Results live in the G-backed `Q/sptm-qsort-median-relocated` directory.
Each side independently produces the actual-MMU/full438 ancestor and its
PAuth keys. Raw inputs are three original-format region rows, three range
records, a raw hidden output slot and a raw private stack. Each original
first executes `88684..88694` to produce its own signed comparator, then
performs an explicit software function-ABI join to `6D934`. Independently,
the C harness executes the same typed pointer producer through its own
actual PACIA instruction. No signed pointer, target Frame, target RAM or
key bank is transferred into C.

All six original targets were saved before C. `checks.json` and
`C-v1/checks.json` report `PASS_SPTM_QSORT_MEDIAN_RELOCATED`:

| Raw pages A/B/C | Selected record | New words including4-word signer | Accesses | PAuth | Comparisons |
| --- | --- | ---: | ---: | ---: | ---: |
| 1/3/5 | B | 95 | 48 | 5 | 2 |
| 5/1/3 | C | 128 | 58 | 6 | 3 |
| 3/1/5 | A | 128 | 58 | 6 | 3 |
| 3/3/3 | C | 130 | 58 | 6 | 3 |
| Unknown BLRAA | Strict6D9B4 | 41 | 20 | 2 | 0 |
| A.current=A.upper | BRK boundary6DB08 | 31 | 17 | 2 | 0 |

Total553 new original words,259 ordered accesses and27 actual PAuth events.
Every case compares85812 applicable physical bytes including the complete
private stack. Every ordered VA/PA path, key, PAuth event, defined GPR/SP/
NZCV, SIMD register, output record and strict state matches. Normal return
is `S+6D240`; the equal-key tie selects C. The saved32234-word ancestor is
CPU/word/read-proof reused, and zero old guest scopes execute again.

Targets, raw inputs, actual firmware word receipts, exact C/header snapshots
and per-case difference files are retained. Both strict cases preserve their
partial frame and all raw output bytes. Successful callee services are zero.

## Integration

The checker exports `fixture/declare_inputs/abi/bind/build`,
`original(c,parent,out,resume=None)`, `extra_action`,
`rawcall(lib,h,state=...,base=...,entry=...,ret=...)` and
`reference(lib,c,stages,out,continuation=None)`.

An original resume consumes only that original's own stopped Frame/overlays,
without raw declaration or pointer re-signing. For a qsort median call,
pass its produced State to `rawcall` at `S+6D934` with return_pc `S+6D240`.
Its X8 must be the caller's own output-record slot. The optional reference
continuation receives the same live context with `median_result` and
`median_state`, after this component's snapshot.

The action23 adapter here handles the median's X22 source; qsort's existing
adapter handles its X8 source. A combined driver dispatches by the bound
BLRAA operands and explicitly enables `qsort_BLRAA_known=True` for the
existing actual-PAuth software domain.

Run from R in WSL:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_qsort_median_relocated_check.py
```

The module builds alone with `-Wall -Wextra -Werror`. Root owns subsequent
large-array partitioning and the continuous main/layout caller connection.
