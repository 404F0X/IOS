# Relocated SPTM leaf lookup and page-permission writer

`87100..872B0` and `877A8..8789C` are reconstructed against the retained M4/21G101 SPTM payload. The relocated API uses explicit image base and profile8; the existing linked-base/profile7 entry remains available. The implementation consumes caller registers and storage through the same mapper Bus, including the real0x70 leaf frame,0x30 writer frame, all callee-saved register pairs, PACIBSP and RETAB. It exports x0..30, SP, NZCV and a known mask for nested callers. The x-array is the caller's supplied register ABI; callers with partially known inputs must intersect inherited output bits with their own input mask.

The leaf follows the actual root at image+5BB30, FC80 level1..3 geometry, phase bits and the bit100 physical-to-virtual region list. It retains each load/store PC and each translation-loop register/flag update. The writer invokes this implementation directly, derives the actual PTE mask/attribute bits, and commits its store at87820 before requesting DSB ISHST at87824 as action11. That action is strict by default. If a caller supplies a defined barrier action, the following86C4C call remains an explicit ordinary-callee dependency, with its real callsite, arguments and return address.

The checker starts from the existing actual-MMU/full438 ancestor by read-proof, executes only these new helper words, and independently recomputes the C ancestor from its raw inputs. Its raw software table/region/stack fixture is a function ABI; it is separate from the CPU's real TTBR tables and from the continuous main producer. No high-VA alias or target memory/key/frame import is used.

Command:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_page_permissions_relocated_check.py
```

Results: `Q/sptm-page-permissions-relocated/checks.json` (`Q` is `C:/Users/Color_Fox/apple-research-generated/20261210`, G-backed junction).

| New raw scope | Original words | Ordered accesses | PAuth events | Outcome |
| --- | ---: | ---: | ---: | --- |
| Three-level leaf |117|50|2|Returns the real level3 PTE slot |
| Missing intermediate backing |77|29|1|Stops at871D8 with the precise missing PA/width |
| Permission writer |148|59|3|Commits the PTE, stops strictly at87824 DSB |

All three PASS. Comparison includes all ordered accesses, VA-to-PA walks, complete recipient overlays, standard PAuth keys/events, all31 defined GPRs, SP and defined NZCV. The original SIMD state is unchanged.342 new words executed; old passed guest scopes executed0 words. Target snapshots precede independent C execution; the target and `C-v1` outputs are retained separately. Unknown barrier/TLB maintenance and fallback callees remain dependencies; the check claims no continuous-main or native-hardware isolation completion.

Reusable checker interfaces: `declare_inputs`, `abi`, `bind`, `original`, `bindlib`, `build`, `rawcall`, `reference`. `rawcall` accepts explicit frame/base/return overrides and returns `(Result, State)`; consumers can invoke the exported C state API directly on their own Bus.
