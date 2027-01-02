# Actual87B68 startup page-kind transition

The implementation follows `research/sptm/startup_words.py:521` and binds every87B68..87DE4 word to the retained M4/21G101 SPTM image. Its ordinary function ABI is X0=physical start, W1=page count, W2=expected kind, W3=new kind, with an explicit caller CPU state and known mask. The real0x80 frame, all six saved pairs, PACIBSP and RETAB use the same recipient Bus and active profile8 CPU. Linked-style profile7 remains supported through the explicit-base API.

The function first checks phase bit100, nonzero W1, RAM start/last-page containment and arithmetic overflow. It derives metadata indices from the physical base. **This87B68 function reads the shared metadata base594E0 directly at87C40; it does not call8C08C.** The metadata wire geometry is the same16B/page geometry consumed by8C08C. No extra helper call or frame is inserted.

At87C50..87C58, a mismatched old kind skips that page. Expected kindFF bypasses this comparison. A matching page stores its new kind at87C60 before reading the real type attribute byte at5BB57+kind*38. The nonrestricted path translates the PA through the actual region list or linear path and invokes the existing `vm_sptm_page_permissions_state_at_reference` at87D20→877A8. Its nested87100 leaf lookup/PTE store execute normally, then DSB87824 remains strict. The restricted path retains87C30→8789C as an explicit unresolved callee. Translation fallbacks likewise retain the real8D558 callsites.

Zero pages reaches87DA8→94A84; the actual target has no successful zero-page return. Range containment and wrap diagnostics retain their actual format pointer and escaped stack arguments. The output known mask filters inherited unknown registers across the permission child and across outer callee-saved restores. X4 is intentionally unknown in all new check inputs and remains unknown.

Command:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_retype_relocated_check.py
```

`Q/sptm-boot-retype-relocated/checks.json` reports PASS. Q is `C:/Users/Color_Fox/apple-research-generated/20261210`; the result directory is a G-backed junction.

| New raw function ABI | Original words | Ordered accesses | PAuth events | Result |
| --- | ---: | ---: | ---: | --- |
| One page, kind2→8 |230|84|4|Metadata and PTE changed; strict87824 DSB |
| Actual kind3, expected2 |66|29|2|Page skipped; real return |
| Zero pages |20|14|1|Real87DA8→94A84 pending and diagnostic stack |

All316 newly executed original words run on each original's own actualMMU/full438 ancestor. Old passed guest scopes execute0 words. Independent C recomputes its raw ancestor and then consumes its own raw function inputs; original outputs are never installed into C. Target snapshots precede C. All ordered reads/writes, VA/PA walks, complete recipient RAM overlays, standard PAuth keys/events, defined GPR/SP/NZCV and exact pending arguments agree. SIMD is unchanged. Every private frame and signed LR participates in RAM comparison.

The positive case is a new component ABI with raw metadata and software page tables. It is separate from continuous main and from native memory-protection admission. No barrier/TLB success service is supplied. The remaining boundary is the actual DSB87824; a caller admitting that architecture operation next reaches the existing86C4C dependency.

Integration exports `Result`, `State`, `declare_inputs`, `abi`, `bind`, `original`, `bindlib`, `build`, `rawcall` and `reference(..., continuation=...)`. `rawcall` accepts the caller's live state/base/entry/return and returns `(result,state)`. The C signature is the committed `sptm_boot_retype.h`; no shared interface changed. Result.old_kind records the expected-kind argument, and changed counts retired87C60 stores, including stores retired before a later strict stop.
