# Relocated SPTM TLB dispatch

`sptm_tlb_dispatch.c` implements the structured `86C4C..86F88` selector on
the caller's existing Bus. The dense `8C08C..8C154` metadata lookup retains
its actual nested frame and signed LR. The entry frame is 0x50 bytes; the
nested lookup adds 0x20. PACIBSP and RETAB use profile8 actions17/18 on the
independently produced active-PAuth CPU and actual MMU mappings.

Kind8 and kind18 select all-ASID operations by adding 0x10000 to the requested
selector. Kind17 reads the metadata halfword at +4 into operand bits63:48.
Metadata +10 selects the real, independently fixed-up pointer at `5C758`;
the selected geometry supplies +48 alignment and +50 address shift. The four
immutable six-entry jump tables at `86F88/86FA0/86FB8/86FD0` are actual Bus
reads. Single-page and range operand construction follow their distinct
target arithmetic, including W-register truncation and the count limit.
Zero pages execute the real no-issue epilogue and RETAB.

The first selected TLBI/SYS requests action20 at its actual PC, passing X9.
The Result records the selected opcode and operand even when the request is
unknown. `emitted` counts accepted issue requests; it remains zero in all
present strict cases. An accepted request expresses issue, with completion
belonging to the caller's architecture policy. DSB87824, DSB87840/ISB87844 and
DMB88208 retain their separate existing policies.

## Evidence

`Q/sptm-tlb-dispatch-relocated` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/sptm-tlb-dispatch-relocated`.
`experiment.json` and `inputs.json.gz` precede all six original targets; all
targets precede the independent C build/results in `C-v1`.

`checks.json` and `C-v1/checks.json` are
`PASS_SPTM_TLB_DISPATCH_RELOCATED`: **441 new original words**, 119 ordered
accesses, 19 original PAuth instructions. Each case compares 85,684 bytes of
applicable physical overlays, all private-stack accesses, VA/PA translations
and page-walk paths, PAuth events/keys, precise strict/pending state and every
known GPR/SP/NZCV. The explicit function ABI defines all31 GPRs, so every GPR
is compared here. SIMD output is outside the State API.

| Raw input | New words | Actual result |
|---|---:|---|
| kind8, pages1, selector1 | 69 | `86EE0 VAALE1IS`, operand `0xFFFE0010600`, strict action20 |
| kind18, pages37, selector1 | 98 | `86E80 RVAALE1IS`, operand `0x891FF8004180`, strict action20 |
| kind17, ASID ABCD, pages1, selector1 | 65 | `86ED4 VALE1IS`, operand `0xABCD0FFFE0010600`, strict action20 |
| kind17, ASID1234, pages4096, selector4 | 98 | `86E68 SYS #0,C9,C2,#1,X9`, operand `0x1234A09FF8004180`, strict action20 |
| kind8, pages0, selector1 | 58 | actual RETAB returns to caller `87840`, no issue |
| kind17, misaligned VA | 53 | `86F00` diagnostic stack stores retire, `86F0C BL94A84` pending |

The 32,234-word MMU/full438 ancestor is reused by its complete read proof;
old guest instructions execute zero times. C rebuilds that ancestor from
its own raw source, including roots and PAuth keys. The raw helper ABI adds
only software stack/dense metadata/global inputs. The geometry pointers
remain outputs of that recipient's full438 loop. No prior LAB state or
original target products enter C.

## API and reuse

The unchanged shared header defines:

```
vm_sptm_tlb_dispatch_state_at_reference(
    bus, image_base, entry, input_State, return_pc, profile,
    invoke, opaque, Result, output_State)
```

State carries `x[31], known_mask, sp, nzcv, sp_known, nzcv_known`.
The caller supplies the actual four arguments: X0 frame PA, X1 VA, W2 span,
W3 operation selector; also the real caller LR/SP and saved-register values.
The original writer call is `8783C BL86C4C`, X0=`*5BB30`, X1=page VA,
X2=1, X3=1, return87840. Result.format is the effective selector (including
0x10000 for the all-ASID family), not the metadata granule selector.

The checker exports `State/Result`, `fixture`, `declare_inputs`, `abi`,
`bind`, `bindlib`, `build(out)`, `rawcall`, and
`reference(lib,c,stages,out,continuation=None)`. The live continuation has
`tlb_result`, `tlb_state`, own reader/domain/Bus and helper collectors.
Build needs only the new C unit and uses `-Wall -Wextra -Werror`.

```
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_tlb_dispatch_relocated_check.py --reference-name C-v1
```

Remaining boundaries: hardware issue/completion are unknown by default;
`87B68` retyping is a separate consumer. Sparse/out-of-RAM metadata lookup
preserves its real phase/PACIA dependency at `8C154` or `8C10C`; the six
new cases exercise the dense inventory produced by startup layout. The
other valid jump-table opcodes and count/type diagnostics are implemented
but add no guest cases in this scope.
