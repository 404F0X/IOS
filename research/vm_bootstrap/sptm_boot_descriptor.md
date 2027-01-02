# SPTM bootstrap descriptor publisher

`sptm_boot_descriptor.c` implements the actual21G101 SPTM function
`S+883D4..S+884C8`, S=`0xfffffff027000000`. Input X0=name pointer,
W1=kind, X2=physical address, W3=page count, W4=descriptor flags. The source
algorithm is `sptm_startup_memory/boot_caller.c:descriptor`, completed using
the actual bound guards, zero-page branch and X4 byte store. Target instructions
are file-backed and cross-checked against `boot_layout_words.py`.

Actual order:

1. Save X29/X30 on the caller stack, read phase S+A53F8 at883EC. Bit7 set
   writes the actual16-byte diagnostic arguments and stops at8846C→94A44.
2. W3=0 follows88444: W4 bit1 set returns immediately; otherwise884C4→94A84.
   The allowed branch reaches no name/kind/count check or descriptor store.
3. NULL name, unsigned W1>=0x37 and existing count>=40 follow actual
   88484/884A0/884B8→94A84 diagnostics respectively.
4. Read count S+A5410 at88408. Increment/store at88418, calculate
   `S+A5418+old_count*40`, then store name+0/8B, kind+8/1B, PA+16/8B,
   page count+32/4B and low flags byte+36/1B at8842C..8843C.
5. Reload actual saved X29/X30 and return with unchanged X0.

Every Bus read/write carries the exact original PC. An input/store fault stops
there and preserves previous writes, including the counter increment before
any descriptor field. `Result.descriptor` observes the actual calculated row
address once reached; `Result.count` is the last actually read/written counter.
An unconsulted counter/descriptor leaves its observation field0. The component
does not add observation reads. Diagnostic calls remain pending, with actual
call/target/return PCs and the defined X0 argument; successful callee services=0.

Reusable Python interface:

```python
import sptm_boot_descriptor_check as desc
g = desc.declare_inputs(k, recipient, stack=stack_address, sp=caller_sp)
stage = desc.abi(recipient, name=name_pointer, kind=kind,
                 physical=physical_address, pages=pages, flags=flags)
w, decoded, source = desc.bind(k)
```

`Result` matches the fixed `sptm_boot_descriptor.h`. C entry is
`vm_sptm_boot_descriptor_reference` with the common Bus/X[31]/SP/return/profile/
Invoke interface. `abi(...,frame=actual_frame)` preserves the complete incoming
GPR/SP/NZCV/Q checkpoint for original composition. `fixture(k,phase=0,count=0,
...)` supplies a fresh explicit software input; `inputs(k)` lists the ten cases.

`declare_inputs` adds raw40×40-byte row storage, a raw16KiB private stack and
immutable actual diagnostic literals. Existing raw recipient storage keeps
ownership; immutable overlapping bytes must agree. Phase/count/name are owned
by upstream inputs. The standalone fixture declares these separately as explicit
software inputs. Default stack0xC000000, SP0xC003E00, software name0x1C00000;
geometry returns `rows`, `count`, `flags`, `name`, `sp`, `private_ranges`.
Phase/count global and raw descriptor storage retain their real SPTM addresses.

The software CPU is Unicorn MAX/CPU3, inactive PAuth, opaque caller return and
serialized single-PE memory.883EC LDAPR is an ordered Bus read under this
profile. Architecture event sequence is empty. Native boot admission is false.

Artifacts are in
`C:/Users/Color_Fox/apple-research-generated/20261210/sptm-boot-descriptor/`:

* `experiment.json`, `source.json`, `inputs.json.gz` and per-case
  `*-input.json.gz`, `*-target.json.gz`.
* `C/*-C.json.gz`, `C/*-difference.json`, `C/checks.json`, `checks.json`.

Ten new component cases/172 original words pass. The experiment preceded all
new original runs; every raw target was saved before C compilation/execution.
Existing passed scopes were not re-executed.

| Case | Original words | Result |
|---|---:|---|
| normal-descriptor |31|count1, row fields/flags byte actually published, full return |
| zero-pages-allowed-before-name-kind-count |13|X0=NULL/kind55 and absent count/rows still return |
| zero-pages-forbidden |13|884C4→94A84 |
| null-name |16|88484→94A84 |
| invalid-kind |19|884A0→94A84 |
| descriptor-count-full |22|884B8→94A84, observed count40 |
| phase-bit7-forbidden |15|8846C→94A44 |
| missing-phase-input |6|strict883EC readA53F8/8B |
| missing-count-input |13|strict88408 readA5410/4B |
| missing-PA-slot-after-partial-publication |24|strict88434 write row+16/8B; count/name/kind writes retained |

Comparison covers every public ordered access, all declared applicable RAM,
strict status/PC/address/width, pending PC/target/return/defined X0, returned
X0/SP and architecture event sequence. Private prologue stack is excluded;
actual diagnostic argument bytes escape that exclusion: phase16B, NULL-name8B,
invalid-kind16B, count-full8B at callerSP−0x20. These bytes are included in both
ordered-access and RAM checks. Zero-page diagnostic has no argument-stack store.

Run from the repository:

```powershell
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_descriptor_check.py
```

The function is ready to compose into883D4→88770 on the same Bus. Native
BootArgs/loader descriptor provenance and the enclosing bootstrap remain upstream.
