# Physical cold control with original m1n1 SPRR functions

`sptm_entry_source_control_check.py` links the original community adapter to
the actual source-loader physical SPTM entry. Its ordinary control/data flow
is checked against `sptm_entry_seed.c`, `sptm_entry_tables.c` and
`sptm_entry_control.c`, which recompute from the same raw inputs. The fixed
m1n1 source is `1c6e5d8914628250709350418546f6bdc426f8cd`.

The software host has explicitly declared named EL12/control/exception
registers, writable register names, permitted maintenance operations,
`supports_gxf=0` and an opaque host vectors address70000000. These are model
inputs rather than native M4 observations. SCTLR remains0 throughout.
SPSR_EL12/ELR_EL12 and the other guest exception registers are independent
inputs, not values inferred from the current trap PC/PSTATE. The actual
source initializer supplies fresh CPU banks and empty retired inventory.

The cached same-domain24791-word original predecessor is reused without
executing it again. Its original-produced Frame/RAM continue only the
original machine. The C branch starts with raw image bytes and partial
BootArgs, then produces its own metadata, tables, NZCV, SP and LR. It imports
no original target result. The first guest VBAR write at6B08C is also applied
through the original source's guest-VBAR case on both paths.

The new original branch executes ordinary AArch64 with Unicorn. Three Apple
MSR words at6B548/568/570 are unsupported by Unicorn and therefore execute
through the pinned source's actual MMU handler. The result records these
three separately as community-model words. Actual source functions include
`sprr_prepare_cpu`, `hv_sprr_activate`, permission-change rebuild checks and
`hv_sprr_deactivate`; MMU-off naturally skips shadow construction. Retired
table handling executes the original function on fresh empty inventory.

Guest VBAR and host trap VBAR remain distinct. The source host writes
physical guest VBAR→70000000→physical guest VBAR while enabling/disabling
SPRR. The guest6B600 MRS still obtains its own physical VBAR. The target then
rebases it and6B60C publishes the high virtual VBAR on both paths.

`Q/sptm-entry-source-control/{checks.json,C/checks.json}` reports
`PASS_SOURCE_SPRR_PHYSICAL_CONTROL_FLOW`:

| New scope | Logical original words | Actual Unicorn words | Source-model words | Stop |
| --- | ---: | ---: | ---: | --- |
| Complete explicit software host |63|60|3|6B610 before APSTS |
| Missing HCR_EL2 |13|13|0|6B548, source1021 |
| Missing AFSR1_EL12 |13|13|0|6B548, source1037 |

All defined GPRs, SP/NZCV, guest/source/host state, ordered architecture and
source events, independent predecessor accesses and strict boundaries match.
The two missing-input paths preserve partial source bank/host effects and
stop inside activation. Total new words89 comprise86 Unicorn words and3
source-model words. The earlier strict no-model control cases are separate.

The cross-check verifies target control/data flow under a declared community
software CPU model. Vendor hardware semantics are shared model inputs;
`vendor_hardware_semantics_independently_verified=false` is retained in the
result. Native CPU locks, PAuth readiness/keys, MMU-on shadow building and
native BootArgs/handoff remain dependencies. The next real instruction is
6B610 APSTS_EL1 polling, followed by APCTL and key setup before SCTLR.M.

Use the existing WSL venv, building the pinned adapter once after recovery:

```sh
python -B -c 'import sys; sys.path.insert(0,"research/vm_bootstrap"); import sptm_entry_sprr_source as s; s.build()'
python -u -B research/vm_bootstrap/sptm_entry_source_control_check.py
```

Targets/results are cached. Changed C/header uses a new `--reference-name`;
changed raw software inputs require another output directory. The source
library must not be overwritten while loaded by a live process.
