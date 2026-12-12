# Relocated arm-io compatibility consumer

`sptm_boot_arm_io.c` implements the explicit-base `74D38..74DB0` phase with
profile 8. It calls the existing explicit-base `72440` path lookup and `726A0`
property implementation on the same Bus. All globals, literals, diagnostic
addresses and instruction PCs use the supplied base. The original linked API
and inactive-PAuth profile 7 remain available.

The local structured `6BF10` strncmp now executes PACIBSP action 17 and the
actual return instruction through action 18. Scalar exits use `6BF50`, bounded
vector exits use `6BFF8`, and vector mismatch/NUL resolution uses `6C02C`.
Each action operates on the independently produced CPU key bank and original
instruction, with the actual caller SP and signed LR. RETAB must branch to
`base+74DA0`. The helper then performs the real `CMP W0,0` and publishes the
`58810` flag at `74DAC`.

## New original/C evidence

`Q/sptm-boot-arm-io-relocated/checks.json` reports six passing new scopes:

| Raw function input | New words | 8B access beats | PAuth events | Result |
| --- | ---: | ---: | ---: | --- |
| missing-arm-io | 287 | 112 | 10 | `75138 -> 94A44`, flag storage retained |
| t8132-vector-mismatch | 1121 | 315 | 32 | Original T8132 string, flag 0, `6C02C` RETAB |
| t8140-scalar-match | 196 | 71 | 4 | Initial unaligned raw DT placement reaches `727C0 -> 79418` |
| bounded-eight-byte-match | 1118 | 313 | 32 | Explicit eight-byte prefix, flag 1, `6BFF8` RETAB |
| t8140-aligned-scalar-match | 1203 | 329 | 32 | Explicit full t8140 string, flag 1, `6C02C` RETAB |
| t8132-scalar-mismatch | 1163 | 319 | 32 | Original T8132 string, flag 0, `6BF50` RETAB |

The total is **5088 new original words, 1459 ordered access beats and 142
PAuth events**. All helper private stack bytes, signed LR saves/restores,
physical RAM overlays (86837..86941 bytes per case), effective VA/actual PA
walks, key bank, strict/pending state and successful defined output registers
match. No private stack access or escaped diagnostic parameter is filtered.
The successful internal boundary is actual `FFFFFE00186F8DB0` (`base+74DB0`).

The initial scalar-placement input is retained under its original filename:
its raw node address was not four-byte aligned and it produced the genuine
ADT range diagnostic. The subsequent aligned t8140 case established that
the complete 13-byte string reaches its final NUL in a vector. A separate
T8132 input with compatible alignment 4 places its byte-10 mismatch in the
scalar prefix and covers the remaining `6BF50` return instruction. Each
experiment was declared before executing its new target; the original inputs
and targets remain unchanged.

The **24945 + 7289** original ancestor words are reused through the existing
word/register/ordered-read proofs, with zero guest reruns. The independent C
path recomputes its own physical MMU tables, key MSRs and all 438 main fixups.
Only afterward does it consume its raw function ABI. Original targets were
saved before C execution. `C-v1/build.log` records a successful build with
`-Wall -Wextra -Werror`; `C-v1` also freezes all three C units and headers.

The raw analysis tree contains the source loader's 21 committed memory-map
pairs under `/chosen/memory-map`. The arm-io cases add a raw `/arm-io` node.
The original string is read from
`DeviceTree.j717ap.im4p.payload:/device-tree/arm-io/compatible` and equals
`arm-io,t8132\0`. The target compares it with its immutable
`arm-io,t8140\0` literal. The t8140 and eight-byte variants are explicit
software controls. The wrapper, all incoming GPRs, SP/FP, raw output byte and
stack backing are declared function inputs; native DT publication remains
upstream.

## Reuse interface

The checker exports `bind(c)`, `Result`, `State`, `fixture(name)`, `build(out)`
and `reference(lib,c,stages,out,continuation=None)`. The live continuation
receives `arm_io_result`, `arm_io_state`, the same reader/domain and helper
Bus/callbacks. Metadata is snapshotted before calling the continuation.
Writes use the common `Domain.write_physical` implementation.

`vm_sptm_boot_arm_io_at_reference` preserves the original Result ABI. The
optional state variant has the same arguments followed by `(Result*,State*)`:

```c
vm_sptm_boot_arm_io_state_at_reference(
    bus, base, entry, x, sp, ret, profile, invoke, opaque, result, state);
```

`State` is `uint64_t x[31], defined_mask, sp, nzcv, signed_lr; unsigned
nzcv_known;`. At successful `74DB0`, mask `0x7ff80301` defines X0, X8, X9 and
X19..X30. X19..X29 preserve their declared caller values; X8 is the published
boolean and X9 is `base+58000`. X30 and `signed_lr` contain the actual signed
LR operand of strncmp's RETAB. SP and final `CMP W0,0` NZCV are exact. Other
volatile registers and SIMD remain outside this state API. Failure leaves an
empty state mask.

Reproduction in the existing WSL environment, from IOS:

```text
python -u -B research/vm_bootstrap/sptm_boot_arm_io_relocated_check.py --reference-name C-v1
```

Saved `target.json.gz` files are reused by the checker. The initial inputs,
alignment-control inputs, source bindings, complete original Frames and
mutable overlays are retained in the Q directory. Changed C/header code
requires a new reference name. CTRR gathering begins at the next `74DB0`
boundary and is outside this component.
