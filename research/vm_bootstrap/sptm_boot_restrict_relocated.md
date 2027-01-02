# Actual8789C restricted-leaf removal helper

`8789C..87A74` is the real helper called by87C30. The next function starts at87A74; normal return is879B0 RETAB and the trailing blocks are its actual diagnostics. Input is X0=virtual start and W1=page count, with an explicit caller state/known mask. The new API is:

```c
vm_sptm_boot_restrict_state_at_reference(bus, image_base, entry,
    input_state, return_pc, profile, invoke, opaque, result, output_state);
```

The implementation executes the actual0x60 stack frame/four saved pairs, phase checks, nested87100 leaf lookup, zero store87908,87A74 VA→PA conversion and8C08C metadata lookup. **The converted address is the PTE slot address.** The halfword at metadata+8 therefore belongs to the page-table page containing that slot, rather than the mapped target page. Leaf and both new local helper bodies preserve their real private saves/loads, signed LR and RETAB.

87918 LDADDH uses W24=FFFFFFFF. Its16-bit update is old−1 modulo65536, returning the old halfword in W9. A zero old value first commitsFFFF, then the real879E8 LDARH observesFFFF and87A04→94A84 publishes the diagnostic. PTE zeroing has already retired. No reference underflow repair or fake return is added.

Action11 is the explicit admission boundary for87918 LDADDH and the original barriers. By default an unknown action stops before retirement. The positive software check declares one processing element and Normal RAM, executes the original LDADDH instruction on Unicorn, and admits the corresponding serialized halfword read/write in C. The unknown-atomic control leaves that action strict after the already retired PTE clear. DSB8792C remains strict in every case. If a future caller admits that barrier,87944→86C4C stays a real pending dependency. The zero-count path first reaches DSB8794C and remains subject to the same policy.

The87A74 region/linear conversion and8C08C in-RAM/sentinel paths are implemented.87A74's uncovered page-table fallback retains86694 as pending after its real metadata helper. An out-of-RAM nonempty metadata search stops at8C0D4, its first unimplemented instruction. These paths are outside the added check cases.

Command:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_restrict_relocated_check.py
```

Results: `Q/sptm-boot-restrict-relocated/checks.json` and `C-v1/checks.json`, PASS. Q is `C:/Users/Color_Fox/apple-research-generated/20261210`; this result directory is a G-backed junction.

| New raw ABI | Original words | Ordered accesses | PAuth events | Outcome |
| --- | ---: | ---: | ---: | --- |
| One leaf, reference2 |204|84|7|PTE zero; reference2→1; strict8792C DSB |
| Atomic domain unknown |199|82|7|PTE zero retained; strict87918 before atomic read/write |
| Old reference0 |209|89|7|PTE zero; reference0→FFFF; actual diagnostic pending |

612 new original words; old passed guest scopes executed0 words. The original targets precede C execution. Both executions independently own their actual-MMU/full438 roots, keys and backing. Complete ordered access/VA-PA walks, all recipient RAM/private stacks, architecture events/keys, known CPU/SP/NZCV and actual pending arguments match. SIMD is unchanged; inherited unknown X4 stays unknown. The input tables and metadata are explicit raw component ABI, with no continuous-main/native admission claim.

The checker exports `Result`, `State`, `declare_inputs`, `abi`, `bind`, `original`, `bindlib`, `build`, `rawcall`, `reference(..., continuation=...)` and `extra_action`. `rawcall` takes optional live state/base/entry/return overrides and returns `(Result,State)`. Integration links only this new C body and the existing `sptm_page_permissions.c`. Existing retype/permission/table source files were not changed.
