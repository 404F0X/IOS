# Real MMU ancestor → main438-node chained fixup

`Q/sptm-main-fixups/checks.json` is **PASS_MMU_MAIN_FULL438_FIXUPS**. The original main executes7289 actual Unicorn instructions from VA `fffffe00186f7638` to internal boundary `fffffe00186f7670`. It reads and rewrites all438 original chain slots, including254 genuine `PACIA1716` instructions; `PACIBSP` also executes genuinely. All254 signed outputs differ from their unsigned operands.

The independent C starts with the same earliest raw source-loader inputs and recomputes `seed→tables→control→PAuth→MMU` once. It then runs the structured main dispatcher on that same live Bus. Comparison passes891 ordered accesses, every VA→PA walk, all255 PAC events and their real CPU fetches, all69260 bytes of mutable physical overlays, every defined GPR, SP/PC/NZCV, SIMD preservation, strict state and pending calls. The original old24945-word prefix is reused through its complete8218-access read proof; no old guest scope executes again.

## Actual lineage and addresses

The original parent is `Q/sptm-entry-mmu/community-shadow-target.json.gz`, with the same `community-shadow` raw input from that directory. Actual loader SPTM physical base is `3008688000`. Its C-produced virtual/physical roots feed the real CPU `UC_TLB_CPU` path. Only physical image storage is mapped into Unicorn; high VA aliases are absent.

Main's actual image base is `fffffe0018684000`, inferred by C from the actual entry minus73638. The immutable source is the same original SPTM firmware used by the source-loader plan. `source-live.json` binds each actual-VA instruction to the physical loader image bytes and the original linked Mach-O section inventory.

The complete original metadata is format7/count1/head54000. The dispatcher traverses all438 slots rather than separately invoking the earlier fifteen-node format7 leaf. `C-live/all438-produced-slots.json` records each original encoded slot, its actual writer PC/value and its authentication bit. Each slot has exactly one original write. The node storage changes by3504 bytes; the real prologue adds96 bytes of caller-stack writes.

## Keys and the independent CPU boundary

`Domain(mmu.Domain)` retains a fresh CPU across the independent C producer chain. When the C PAuth producer computes each standard-key operand, this CPU executes the actual original MSR at its true physical PC and checks CPR readback. All ten standard keys therefore arise from that recipient's own real constant/ADD/MSR producer. No completed original key bank, RAM or Frame is an input to C.

Before main, the retained C CPU maps its own source-backed physical image and its own C-produced table bytes, loads its own produced control registers, and enables actual `UC_TLB_CPU` translation. Actions16/17 execute the original `PACIA1716`/`PACIBSP` instructions. Code hooks check their physical fetches through the C recipient's own roots. C computes all raw-pointer parsing, target/modifier arithmetic, chain progression and in-place stores independently; PAuth itself is the explicitly named CPU-instruction oracle boundary. This uses Unicorn's selected ARM64_MAX architecture rather than a claim about native Apple PAC implementation.

The original path resumes its own saved MMU ancestor Frame/keys/overlays. Those original outputs are confined to the original continuation. The earlier standalone high-VA/MMU-off attempt remains in `actual-PAuth-Unicorn-failure.json.gz`, `input.json.gz`, `experiment.json` and `standalone-attempt-check.py`; it retired zero words and was replaced by the actual MMU ancestor.

## Raw callee-saved ABI and architecture comparison

The existing seed target declares `X[i]=0x66110000+i`. Main first saves the previously unused X19/X27/X28/X29. This new scope explicitly carries those same four raw input values. `prefix-read-proof.json` checks all24945 cached original words' register read/write sets: none accesses these four registers, and none accesses SIMD. The earliest loader/BootArgs input also passes every old ordered read. The four values are therefore declared raw input preserved through an unused prefix, never values copied from a target Frame.

All defined ancestor values come from C producers. Main's defined-register mask is `7ffbff03`. Ancestor incidental volatile X2..X7 and X18 remain unconsumed, unescaped and outside that mask; the full actual original Frame is still saved. Every register saved by the main prologue is defined and all stack bytes are compared. The current scope leaves X0 pointing at the genuine producer-translated partial BootArgs.

## Original hook correction and cached two-word prefix

`target-live.json.gz` preserves the first two retired words and a failed oracle annotation at the firstSTP. `UC_TLB_CPU` data hooks deliver physical addresses; the initial annotation incorrectly walked that already-physical address again. `experiment-access-v2.json` records the correction before the new target.

`target-live-v2.json.gz` resumes that saved strict-before-STP Frame. Its earlier `PACIBSP` and SUB are reused without reexecution. The corrected oracle derives the effective VA from the bound instruction's memory operand and beat offset solely for trace annotation, then checks that the actual CPU hook PA equals the real page-table walk. The CPU still executes every instruction. The full scope comprises2 reused current-scope words plus7287 new continuation words, totaling7289 unique original words.

## Reusable API

`sptm_main_fixups.h` aliases the unchanged-layout main Result and exports:

```c
vm_sptm_main_fixups_reference(bus, actual_entry, x, sp, nzcv_nibble,
                              invoke, opaque, &result);
```

Link `sptm_main_fixups.c` and `sptm_main_entry.c`; GCC`-std=c11 -O2 -Wall -Wextra -Werror` passes. The shared main entry supports legacy profile7 and genuine signing profile8. Its code/data PCs follow `entry-73638`, so the former fixed linked ABI remains accepted.

Checker exports `Result`, `bind(c)`, `declare_inputs(k,c)`, `fixture(parent)`, `abi(c,frame=None)`, `Domain`, `build(out)`, `bindlib(lib)` and `reference(lib,c,tp,pp,parent_library,continuation=None)`. `tp` is the existing table target and `pp` the existing PAuth target, used only for read proofs. `parent_library` is from `sptm_entry_mmu_check.build`.

The optional continuation runs before the live Bus closes. Context retains the MMU context fields and adds `main_bus`, `main_result`, `main_defined_mask`, `main_callbacks`, `main_accesses`, and `main_strict`; `main_bus` translates virtual reads/writes through this same C recipient's roots. Its architecture callbacks retain the actual C-produced key CPU. This allows a later stage to consume the C's own fixed slots directly.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_main_fixups_check.py
```

Existing target/C files are cached. New outputs stay under the existing Q path, which root relocated to G storage after the C-volume space failure; no target was deleted. The next real instruction is73670 (phase/BootArgs-copy/DT prefix), before the existing workspace producer73878.

Descendants use `Domain.write_physical(PA,data)` to commit to the same physical
reader and retained CPU backing. For a new CPU API page it initializes only
bytes already known to this recipient's raw source or own producers. Unknown
bytes remain unknown to every Bus read and page-table walk. The CPU write must
succeed before the reader commits; an unavailable physical API mapping becomes
a strict `Unbacked` result. This fixes the seed-erasure case whose destination
was a raw ADT page outside the initially mapped SPTM image. Evidence is
`Q/sptm-boot-entropy/seed64-copy-clear/C-seed64-v3/`; the original875-word target
was retained. Parent result lists are snapshotted before live continuations so
their serialized observations retain their own scope.
