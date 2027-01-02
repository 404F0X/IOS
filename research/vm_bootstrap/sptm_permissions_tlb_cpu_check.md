# Actual CPU TLBI through the writer's authenticated caller return

`Q/sptm-permissions-tlb-cpu/checks.json`: **PASS_SPTM_PERMISSIONS_TLB_CPU**.
The new original executes12 words after the existing224-word checkpoint and
returns to the caller at relocated736B8, with no strict/pending state. Its
independent C recomputes the raw writer/dispatcher prefix on its own live
recipient before completing the same epilogues.

## Interfaces and actual sequence

Header`sptm_permissions_tlb_cpu.h` keeps the established Result layout via a
type alias and exports:

```c
vm_sptm_permissions_tlb_cpu_state_at_reference(bus, image_base, entry,
    input_state, return_pc, profile, invoke, opaque, result, output_state);
```

Entry remains877A8. The wrapper directly invokes the existing
`sptm_permissions_tlb.c` aggregate. When that real dispatcher has returned to
87840 (`dispatch.returned=1`), it consumes that exact State/Bus, not an external
successful service. Stage3 covers the post-call epilogue; stage4 and
`returned=1` mean the actual caller return completed.

1.86EE0 issues the real`D50883E9 / TLBI VAALE1IS,X9` on the same existing
  `domain.cpu`, using the C-produced operand. No replacement CPU, roots,
  Frame/key import or host TLB flush occurs.
2.86EE4/8/C restore the dispatcher's three stack pairs;86EF0 restores SP;
 86EF4 executes actual RETAB to87840.
3.87840 DSB ISH and87844 ISB execute their actual words on that live CPU.
4.87848/4C read the writer's two saved pairs,87850 restores SP, and87854
 executes actual RETAB to the supplied caller return. Each LDP reads both
 beats into temporaries before committing either GPR.

The original prefix's`software_dsb_domain` remains intact. The new explicit
keys`tlbi_cpu_domain` and`permissions_tlb_post_domain` require the probed
Unicorn2.1.4/UC_TLB_CPU backend, one PE, synchronous Normal RAM, no DMA or
asynchronous observers, and no native-completion claim. The post domain also
declares zero outstanding software transactions. Missing/wrong contexts or
any other TLBI PC/opcode remain strict. The callback asserts the live MMU is
active before issuing a new CPU operation.

`sptm_tlbi_cpu_domain.py` exports`is_known`, `issue_event`, and
`step(cpu,c,base,kind,pc,word,operand)` for a step/action callback. The checker
exports`bind`, `original(...,resume=...)`, `extra_action`, `build`, `rawcall`,
and`reference`. Profile8 executes real PACIBSP/RETAB; inherited unknown X4
remains unknown throughout the final State.

## Evidence and bounded result

- `writer-prefix-read-proof.json` checks all224 retired words, ordered reads,
  VA/PA paths, private RAM and unchanged key bank against the identical raw
  input. Its rejected/unretired action20 event is replaced by the actual new
  issue. The original never reruns those224 words or older ancestor guests.
- `target.json.gz` is saved before C execution; `C-v1/` freezes all four C
  compilation units/headers and the new CPU provider.
-236 total original words,12 newly executed;88 ordered memory accesses;
 8 actual PAuth events;85,752 compared mutable physical bytes; no high-VA alias.
-Complete mutable RAM, private stack, ordered accesses/actual VA→PA paths,
 PAuth/key bank, architecture-event order, all exported known GPR/SP/NZCV,
 exact return/strict/pending agree. Final known-mask`0x7FFFFFEF` retains unknown
 X4. The original also preserves every SIMD register in this scope.
-Exact final architecture order: TLBI→dispatcher RETAB→DSB ISH→ISB→writer
 RETAB. TLBI emitted1, overall returned1, strict empty.

The separate raw probe already demonstrates stale address/permission cache
invalidation for this instruction. This integration establishes actual
same-CPU instruction issue and return under the explicit software domain.
Native Apple hardware broadcast/completion and other-PE/DMA observations
remain unknown. Other TLBI opcodes are not enabled by this provider.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_permissions_tlb_cpu_check.py
```
