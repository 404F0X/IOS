# Permission writer → real TLB dispatcher on the same recipient

The new aggregate executes the unchanged `vm_sptm_page_permissions_state_at_reference` from877A8 and joins its actual8783C pending call to the unchanged `vm_sptm_tlb_dispatch_state_at_reference` at86C4C. The writer's returned partial CPU state is the dispatcher input, including its current SP, private writer frame, actual BL-produced LR87840 and known mask. No successful callee service installs a return value or completed output. Inherited unknown X4 remains unknown; inherited caller bits are filtered before the join.

Public API, in `sptm_permissions_tlb.h`:

```c
vm_sptm_permissions_tlb_state_at_reference(bus, image_base, entry,
    input_state, return_pc, profile, invoke, opaque, result, output_state);
```

State is the existing TLB-dispatch State shape. Result contains aggregate counters/status, stage/callee_joined and both original child Results. `writer.status=4` retains the real captured pre-dispatch boundary for evidence; after the join the aggregate status/stop come from the dispatcher. `returned` remains0: this component never claims execution of the writer's post-call87840 DSB/87844 ISB/epilogue. A future accepted dispatcher return reaches that unimplemented aggregate boundary explicitly.

## DSB admission

The raw software case declares exactly one processing element, synchronous Normal-RAM Bus writes, no DMA/async observers and zero outstanding software transactions. In that explicit serial software domain, the original CPU **executes and retires**87824 DSB ISHST, and C records the matching domain event. The event explicitly has `hardware_completion=false`. Unknown/native domains remain rejected by the original architecture action. No TLBI issue or hardware completion is supplied.

The configuration key is `software_dsb_domain`; the ancestor's existing `barrier_domain` is preserved. The policy admits only the exact87824 opcodeD5033A9F, with all declared domain fields present. Removing the policy produces unknown admission; it never defaults to a successful domain. The actual action20 TLBI request is strict independently of DSB admission.

## Added scope and result

Command:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_permissions_tlb_relocated_check.py
```

`Q/sptm-permissions-tlb-relocated/checks.json` and `C-v1/checks.json` report `PASS_SPTM_PERMISSIONS_TLB`. Q is `C:/Users/Color_Fox/apple-research-generated/20261210`; the result directory is a G-backed junction.

The one new raw877A8 function ABI supplies its original VA/attribute/software page tables plus kind8 root metadata. Its existing geometry pointers are independently produced by that recipient's full438 startup. Both executions use their own actual-MMU roots/key banks/backing. The original target precedes C execution.224 new original words,78 ordered accesses,6 actual PAuth events and85752 mutable physical bytes match completely, including all private stack frames, VA/PA paths, standard keys, known CPU/SP/NZCV and unchanged SIMD. Known mask is7FFFFFEF. Old passed guest scopes execute0 words; successful callee services are0.

Actual87824 retires,8783C BL86C4C executes, and kind8/single-page/selector1 chooses86EE0 VAALE1IS, opcodeD50883E9, operandFFFE0018660. Both stop strictly before this action20 issue at relocatedFFFFFE001870AEE0. `emitted=0`, aggregate returned=0, and no87840 return is fabricated.

Build dependencies are `sptm_permissions_tlb.c`, unchanged `sptm_page_permissions.c`, unchanged `sptm_tlb_dispatch.c`. Checker reuse APIs are `Result`, `State`, `declare_inputs`, `fixture`, `abi`, `bind`, `original`, `build`, `rawcall`, `extra_action` and `reference(..., continuation=...)`. No shared C/header/checker was modified. Continuous main/native admission and TLBI issue/completion remain outside this new raw component scope.
