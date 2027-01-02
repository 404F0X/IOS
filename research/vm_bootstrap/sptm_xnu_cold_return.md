# KC cold-entry caller after the slide return

Input is each actor's actual `arm_slide_rebase_and_sign_image` return at
`A8C4074`. Runtime base `FFFFFE0031684000` gives entry `FFFFFE003BF48074`.
The fixed image is `P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`.

| KC offset | File offset | Little-endian bytes | Instruction |
|---|---|---|---|
| A8C4074 | 38C0074 | 1000e0f2 | MOVK X16,#0,LSL#48 |
| A8C4078 | 38C0078 | 1000c0f2 | MOVK X16,#0,LSL#32 |
| A8C407C | 38C007C | 1000a0f2 | MOVK X16,#0,LSL#16 |
| A8C4080 | 38C0080 | f00180f2 | MOVK X16,#15 |
| A8C4084 | 38C0084 | 20142000 | GENTER X16, component boundary |

Public `xnu-xnu-10063.141.1/osfmk/arm64/sptm/start_sptm.s:142..147`
identifies this as `SPTM_FUNCTIONID_FIXUPS_COMPLETE`: the first SPTM request
after XNU fixups. Four actual MOVKs produce dispatch ID15. The next required
component is the own source handle's XNU-to-SPTM GENTER world/frame transition
at runtime `FFFFFE003BF48084`. This module stops there with status4,
missing`00201420`, width0 and zero GENTER retirements. Pending `return_pc`
identifies sequential`4088`; LR keeps its actual value.

Use `vm_sptm_xnu_cold_return_bounded_reference` with the usual Bus, runtime
base, actual entry PC, complete State, retirement limit, Result, output State
and steps. Limit4 returns status6 at`4084`; a larger limit exposes GENTER.
The context variant carries partial X16 halfword known bits when stopping
between MOVKs. It promotes X16 only after all four halfwords are known.
The block has zero RAM accesses and zero Bus actions, and preserves SP/NZCV.

Only strict compilation is performed here; the main bounded checker supplies
the original/C runtime comparison from its own eventual slide-return states.
