# Own source slot through the physical entry and full438 main fixups

`Q/sptm-entry-source-slot/C-v1/checks.json` is
`PASS_SOURCE_SLOT_PHYSICAL_MMU_FULL438`. Each implementation independently
publishes source r2 BootArgs, derives the physical entry X0 from its own
allocation result, and reaches actual main `FFFFFE00186F7670` with
`X1=FFFFFE001907C000`. The first BootArgs read is physical
`30086EF010` (linked6B010), PA`300907C000`, width8.

## Inputs and publication order

The raw case retains the existing source tail/late/final-ADT inputs and the
already declared CPU/vendor context. `publish(reader,c,which)` runs
`sptm_loader_handoff.produce` into that implementation's fresh recipient.
The source publishes736 r2 bytes at its own `BootArgs_address=300907C000`,
reserves4000 bytes, publishes3664 final-ADT bytes at300863C000 and returns
top3009080000. The736 bytes are retained unchanged, including the source
cmdline. No analysis BootArgs writer or analysis tree is published here.

After source publication, the existing raw
`complete_source_input.trailer` supplies424 explicitly SOFTWARE bytes at
300907C2E0. The source publication still ends at2E0; this tail is recorded
separately and is not attributed to the source writer. It provides the
complete488-byte storage extent needed by the later copy consumer.

The entry input is assigned from the local producer result, without a source
slot constant or a completed target value. The original physical runner
starts a fresh CPU and executes68388 through the initial table producer.
Its own resulting frame feeds source-control, PAuth, MMU and full438 runners.
The full438 runner's backend-access predecessor is also this experiment's
newly produced PAuth frame. Original-only continuation restores its own
retired state; the independent C path rebuilds all producers from raw input.

The pinned community SPRR/vendor shadow, host registers, serialized Normal
RAM ordering and Unicorn PAuth access settings remain explicit SOFTWARE CPU
inputs. Standard key writes and PAC instructions execute in the independent
CPU domain. The actual produced16KiB TTBR tables supply UC_TLB_CPU translation.
Native Apple hardware/PAC and native BootArgs admission remain unresolved.

## Results

| Changed-input original scope | Executed words | Stop |
| --- | ---: | --- |
| Physical entry and initial tables | 24791 | PA30086EF374 |
| Source SPRR control | 63 | PA30086EF610 |
| Cold PAuth setup | 68 | PA30086EF748 |
| MMU enable and real RET | 23 | FFFFFE00186F7638 |
| Full438 main fixups | 7289 | FFFFFE00186F7670 |
| Total | 32234 | before the main BootArgs copy |

All scopes used the changed physical pointer. Old guest scopes were executed
zero times. Original targets were saved before independent C execution.
The comparison includes complete MMU-prefix accesses/RAM/architecture events
and defined CPU state, both own source publications, all891 main accesses,
all90540 mutable physical bytes, all438 rewritten nodes,254 authenticated
fixups,255 main PAuth events, actual key banks and own-root VA/PA walks.
The source-to-entry pointer and resulting actual main X1 agree.

## Reusable continuation API

`fixture()` returns raw inputs with the previous software entry slot stored
only as provenance. `originals(c,out)` returns `(stages,fixups_target)`;
stages are the new tables/control/PAuth/MMU original results. Existing new
targets can be reused without executing them again.

`reference(c,stages,out,continuation=None)` computes source and all C producers
once. Its callback receives the existing fixups context:
`reader`, `domain`, `main_result`, `main_bus`, `main_callbacks`,
`main_defined_mask`, and `prepublication`. The latter contains the local
`producer`, derived `entry_X0`, and separate raw-tail provenance. At the
callback, `main_result.pc=FFFFFE00186F7670` and its X1 already names the own
source slot. The CPU's keys and actual TTBR domain remain live; no X1 override
is needed for the next actual copy. Callback output is returned under the
fixups continuation. This API does not import target RAM, frames or keys.

The next unexecuted consumer is linked73670's real488-byte copy. The source
final ADT retains the existing source-input semantics. Any subsequent
analysis ADT publication or disabled-Aux/TrustCache/entropy controls must be
declared as software inputs before their actual consumers.

Run with the existing researcher venv and a G-backed output directory:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_entry_source_slot_check.py
```

Defaults are `Q/sptm-entry-source-slot` and `C-v1`; `--targets-only` stops
after saving the changed-input originals. The successful results were not
rerun after documenting this milestone.
