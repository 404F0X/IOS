# Explicit cold guard and original DATA initialization

The same runtime machine resumes the arena checkpoint at `95978`, retaining
the unknown-input parent Frame. The new branch requires the explicit
`--cold-file-image` flag. It materializes only the four missing initial bytes
at VA `d9d70`, translating each byte through the original same-machine PTEs.
Those bytes come from this exact image's `__DATA,__data` file offset `ddd70`
and are zero. This is a cold file-image input, not a runtime observation.
Existing physical bytes are retained. No other unknown DATA is automatically
materialized, and no existing cleared region is replaced.

The parent-established image evidence is: `__data` VA `d9900`, size `f60`,
file offset `dd900`; no dyld fixup command and zero `__data` relocation count.
The later real writer is `94ad0 ADR X19,d9d70` followed by `94af8 STR D0,[X19]`,
after the still-unknown CLIDR read at `94ac0`. The current original cache guard
therefore consumes the explicit initial zero and returns at `959a4`.

Three new target stages execute and are saved before independent checks:

| Saved target | Original instructions | Result |
| --- | ---: | --- |
| `actual-cold-cache-guard-return` | 11 | Actual `95974` return, `95c0` epilogue, runtime branch and `94ab8 BL95a0`; PC `95a0` |
| `actual-DATA-copy-first-store-missing` | 28 | Actual `95a0` computes destination `d9900`, end `da860`, source `a8000`, length `f60`; original memcpy stops at first destination store `93720` |
| `actual-DATA-copy-CLIDR-target` | 975 | After exact raw destination backing admission, original copy finishes, returns through `94abc`, and stops at `94ac0 MRS X26,CLIDR_EL1` |

The copy backing admission provides **3932 CC bytes** within the exact
`__data` destination and preserves the four already consumed cold bytes.
The unchanged paused memcpy Frame resumes at its first store; the caller and
copy prefix are not replayed. The original copy produces all **3936 DATA
bytes** from its actual `a8000` source through normal target memory reads.

Result: **1014 new original instructions**, parent-prefix replay **0**.
Each stage passes Unicorn comparison of all GPR/SIMD/SP/PC/NZCV, complete
physical RAM and ordered committed writes. Independent C models the guard
return and caller, copy prefix and its saved stack frame, the full aligned
copy loop/tail, and the final return. It compares all DATA, all physical RAM
and complete GPR/SP/PC/NZCV state. Architecture values, inputs, events and
MMIO state retain their parent state. The existing explicit non-native CPU
and DCZID/EL1 profiles are unchanged.

The exact new strict boundary is **PC `0x94ac0`, word `3a0039d5`, error 3,
detail `0xd539003a`**, because `clidr_el1` is absent. Final SP/FP are
`0xea9d0`, LR is `0x94abc`; X26 retains `0x4b8180`. The later cache-field
writers, bootstrap context, heap and configuration remain beyond this read.

Reproduce from IOS with the existing WSL venv:

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_data.py --cold-file-image
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_data_check.py
```

Artifacts are in `Q/ane-mmu-runtime-data/`: the three named target files,
`raw-DATA-backing-admitted.json.gz`, per-stage original-word oracle caches and
PCs, `checks.json`, `independent-checks.json`, `source.json`, and the generated
map. C builds with `gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.

`restore_checkpoint(payload, artifact_root, directory, stage=None)` returns
`(saved,bus,architecture,frame,native)` without guest execution. The default
restores the final CLIDR Frame. Any saved stage name, including
`raw-DATA-backing-admitted`, restores that precise Frame and original physical
RAM layout. `source.json` links the preserved native-unknown arena checkpoint;
the new cold-file-image state is an explicit child branch of that checkpoint.
