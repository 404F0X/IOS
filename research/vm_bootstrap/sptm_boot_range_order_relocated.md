# Relocated SPTM range/order validator

`vm_sptm_boot_range_order_at_reference(bus,image_base,entry,x,sp,return_pc,profile,invoke,opaque,result)` implements the existing `73914..73B4C` validator with an explicit image base and profile8. Its required-property calls now use `vm_sptm_debug_header_at_reference`; PACIBSP/RETAB execute through the existing real architecture callbacks. The linked-base API remains a wrapper with unchanged result layout and profile7 behavior.

## Result

`Q/sptm-boot-range-order-relocated/C-relocated-v2/checks.json` reports **PASS** for two new actual-MMU function-ABI cases. Original targets were stored before independent C execution.

| Input at73914 | New original words | Public accesses | Actual PAuth actions | Mutable physical bytes | Boundary |
| --- | ---: | ---: | ---: | ---: | --- |
| All21 committed source-loader fields, AuxKC absent | 4,061 | 869 | 134 | 316,388 | `73AA0`, NULL/8B load at order index4 |
| Explicit software-disabled AuxKC pairs, unchanged F600 TrustCache length | 6,084 | 1,246 | 204 | 316,540 | `73AF4 ->94A84`, A00 gap at order index6 |

The source case accepts four image pairs. The control skips two explicit `(-1,-1)` AuxKC pairs, then compares the unchanged TrustCache end with the following BootKC-rx start and takes the actual diagnostic. It does not round TrustCache or publish AuxKC sentinels as source-loader output. The diagnostic's48 escaped stack bytes are included in the complete RAM comparison.

Every public access and its byte value, complete VA/PA translation path, all mutable physical overlays, PAuth event and standard key value agree. Strict status/PC/address/width and the actual BL73AF4 call target/return/defined argument agree. Source NULL fails through an actual Unicorn translation exception at the bound `LDR X8,[X0]`; the adapter records that precise pre-instruction load boundary after proving the actual TTBR0 walk has no mapping. C independently reaches the same missing translation. No faulting load value is supplied.

## Producer ownership

Both sides use their own full438 fixup producer; no per-node pointer fixture is installed. The original's existing MMU/full438 ancestor is reused by its previous CPU/word/ordered-read proofs (32,234 words). The identical already-passed workspace target is reused by a new complete input/initial-Frame/key/fetch-word/VA-PA/ordered-read proof (15,876 words). It is not executed again. C independently recomputes MMU, keys, full438 and workspace on its own recipient for each case.

The workspace function ABI first uses its unchanged one-property BootKC-rs query input. At73914 the validator receives the explicitly declared raw source21 analysis node and wrapper; the second case adds its explicit AuxKC control there. The raw register ABI supplies the existing workspace pointer-field addresses, preserved caller registers, and query environment. Its pointed-to workspace values come from the actual producer. This is a composition of two declared function ABIs on one recipient, not an enclosing main-caller continuity claim. Native finalDT and live loader inputs remain upstream.

## Evidence-driven C fix

`C-relocated-v1/` retains the first C failure: only two temporary stack accesses differed. Real73924 is `LDR X19,[X0]`; C retained that value only in its local lower bound and failed to update X19 before the next helper saved it. The C producer now also assigns `x[19]=lower`. This makes the genuine callee's temporary save/reload match. The original targets were retained and reused; only the changed C was rerun under the new reference name.

## Reuse

The checker exports `cases`, `range_case`, `bind`, `replay_workspace`, `original`, `build`, `reference` and `compare`. `reference` uses the common `sptm_memmove_relocated_check` live-MMU helper harness and the workspace DCZVA extension. C callers can directly invoke the new `_at_reference` entry with their own produced state.

From the repository in the existing WSL environment:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_range_order_relocated_check.py
```

Default results are at the G-backed `Q/sptm-boot-range-order-relocated` junction. Total new original words: **10,145**. Old guest scopes reexecuted: **0**. Source files, inputs, targets, both C versions, original failures and full differences remain saved.
