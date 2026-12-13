# Same-recipient87B68 →87C30 →8789C integration

`vm_sptm_boot_retype_state_at_reference` now executes the actual restricted child at87C30 directly through `vm_sptm_boot_restrict_state_at_reference`. Both use the same Bus, reader, roots, keys, current SP, signed caller LR and known-mask lineage. The parent's nested return is87C34. Child read/write/action counts, pending and CPU state are propagated. The existing permission-writer call count remains specific to877A8; this restricted branch does not increment it.

The branch is selected from **new kind**, separately from the phase check.87C0C..87C18 produces `0x0048000002000002 >> new_kind`;87C7C tests its bit0. New kind1 selects8789C. Its real property byte at5BB57+1*38 isFF, read at87C64; that byte is not the restricted selector. Phase bit100 remains a prerequisite for the whole operation.

The added raw function ABI starts with target-page kind2, new kind1, and a page-table-page reference count2. It provides two distinct raw16-byte entries under one594E0 metadata-base pointer. Nothing is imported from a finished child output. Original target and independent C each start from their own actualMMU/full438 ancestor and execute the full new function scope. X4 is deliberately unknown and remains unknown after both nested calls.

Command:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_retype_restrict_check.py
```

`Q/sptm-boot-retype-restrict/checks.json` and `C-v1/checks.json` report `PASS_SPTM_BOOT_RETYPE_RESTRICT`:286 new original words,109 ordered accesses,8 real PAuth events,85768 mutable physical bytes, known-mask7FFFFFEF. The original target is saved before C execution. Old passed guest scopes execute0 words; successful callee services are0. All RAM/private frames, ordered VA/PA walks, PAuth/key bank, defined CPU/SP/NZCV and strict PC agree; SIMD is unchanged.

The actual ordered writes are87C60 target metadata kind2→1,87908 PTE→0,87918 page-table references2→1. The original executes the actual LDADDH instruction under the explicit one-PE/Normal-RAM domain. Independent C uses that same declared admission and serialized halfword Bus operation. Both then stop strictly at8792C DSB ISHST.87C30 has no pending/service shortcut.

Build dependencies are `sptm_boot_retype.c`, `sptm_boot_restrict.c`, `sptm_page_permissions.c`. Their existing headers/APIs are unchanged. The original retype checker adds only the restrict compilation unit; its old three cases are not rerun. Reusable new-checker functions are `fixture`, `bind`, `abi`, `original`, `build` and `reference`. Future C consumers link the same three units and supply their own same-recipient state.

This added case is a component ABI; it is not continuous main/native admission. Unknown atomic domains remain strict at87918 in the helper's separate retained check. The remaining admitted-atomic boundary is8792C; if its hardware action becomes defined, the next TLB helper86C4C remains a true dependency.
