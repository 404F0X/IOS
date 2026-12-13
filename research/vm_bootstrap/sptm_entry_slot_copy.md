# Physical source slot through the actual main copy and DT return

`Q/sptm-entry-slot-copy/C-v1/checks.json` is
`PASS_PHYSICAL_SOURCE_SLOT_COPY_DT`. The actual entry's own
`X0=300907C000` survives through X20/X21 and the MMU/full438 main prefix.
At73670, `X1=FFFFFE001907C000` already names that source slot. The actual
488-byte copy and72924 DT initializer return to`FFFFFE00186F7698` with
phase3. This is the same main caller: no X1 or other GPR override is applied.

## Inputs and sequence

The unchanged physical prefix is the passed `sptm-entry-source-slot` case.
Its original tables/control/PAuth/MMU/full438 results provide only the
original continuation;32234 old guest words are not executed again. The
independent C path recomputes its own source and all physical producers from
the same raw inputs before entering the new consumers.

Each side's existing source producer publishes736 r2 BootArgs bytes at its
own allocated300907C000 slot, then the existing424 raw software-tail bytes
are supplied at300907C2E0. Both the source's cmdline and its published736-byte
prefix remain unchanged. This experiment does not republish BootArgs.

After the full438 snapshot and before73670, the shared
`sptm_main_source_slot_check.publish_tree` recipe independently rebuilds the
analysis ADT using the local producer. Its BootArgs pair is exactly the own
producer's `(300907C000,4000)`, ending at source top3009080000. The recipe
checks its duplicate BootArgs build against the existing prefix, then commits
only the1888-byte ADT write at300863C000. The earlier source final ADT was3664
bytes; remaining physical storage retains those earlier known source bytes.
The resulting whole mutable RAM, including that storage, is compared.

The analysis ADT, disabled-Aux/TrustCache/entropy controls,424-byte tail and
existing vendor/shadow/ordering context remain explicit SOFTWARE inputs.
Source publication and the physical pointer connection are real within this
declared domain; native BootArgs and Apple hardware/PAC admission remain open.

## Results

| Newly executed changed path | Original words | Ordered accesses |
| --- | ---: | ---: |
| Main73670 copy through its72924 call | 245 | 298 |
| Actual72924 initialization and RETAB | 953 | 328 |
| Total | 1198 | 626 |

The new originals are saved before the independent C run. The comparison
passes all ordered accesses, real TTBR VA/PA walks, applicable PAuth events,
all92024 mutable physical bytes, defined copy GPRs and full SIMD state, actual DT
callee-saved/SP preservation and restored signed LR. The DT initializer
publishes phase3 and returns to73698. X20 and X21 both retain300907C000.
The software BootArgs reservation lies below AVAILABLE's3009080000 start.

## Reusable API

`fixture()` derives the raw case from the passed physical-entry input.
`targets(c,out)` returns `(stages,copy_target,DT_target,tree_receipt)` while
reusing the unchanged physical originals. It executes only missing new
copy/DT targets; the real original frames supply every GPR.

`reference(c,stages,out,continuation=None)` composes the existing
`sptm_entry_source_slot_check.reference` with the existing copy/DT C APIs.
The copy-source callback publishes only the analysis tree, then returns
`physical_entry_connected=True`. The shared boot API consequently asserts
the naturally produced X1 and passes its existing register array unchanged.
The default whole-BootArgs republication path is bypassed.

The optional callback runs at the real73698 return and receives the live
existing DT context: `reader`, `domain`, `dt_result`, `dt_bus`,
`dt_callbacks`, `entry_frame`, `defined_preserved_mask`, `dt_signed_lr`,
`bootargs_result`, `main_result`, and `prepublication`. The latter contains
this C run's own source `producer` and separate software-tail provenance.
Callback output appears in the DT result's `continuation`. The CPU's actual
keys and produced TTBR tables remain live for the next consumer.

The next unexecuted instruction is main73698's post-DT continuation toward
the checked randseed header. Known DT callee-saved/SP state is available;
volatile GPR/SIMD definitions retain the existing DT API's masks.

Run using the existing researcher venv:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_entry_slot_copy_check.py
```

Defaults are G-backed `Q/sptm-entry-slot-copy` and `C-v1`. `--targets-only`
saves the new original scopes without C. Successful results were not rerun
after documentation and source freezing.

## Continuation from the physical recipient

Run `sptm_entry_slot_layout_check.py` from the same WSL environment.
The saved DT endpoint supplies X20 and X21 from the physical producer.
The new original executes 35 header, 875 first entropy, 914 tail and
17,790 workspace words. The header generates its own 64-byte capacity.
The workspace replaces both saved PA registers before the range loop.

At `73914` all input registers match the earlier function-ABI range
entry. The saved range, descriptor and layout journals are consumed
only after checking the complete incoming CPU state, keys, fetches,
VA/PA translations and ordered reads on the new recipient. Only the
logged stores advance its memory. The 55,770 reused words break down
into 13,011 range, 32,297 descriptor and 10,462 layout words.

`Q/sptm-entry-slot-copy/layout/C-v1/checks.json` records
`PASS_PHYSICAL_SLOT_LAYOUT` at `88A78`. The independent C chain starts
from its own raw source, produces the physical argument and the analysis
tree, and passes all eight producer comparisons. The final layout slice
agrees on 2,385 accesses, 337 PAuth events and 339,090 mutable RAM bytes.
The two paths produce identical 40-byte records for all 22 descriptors.
The resulting 16,375 distinct pages include the loader's page immediately
below AVAILABLE. Metadata and page-table construction for this recipient
start at the next boundary.
