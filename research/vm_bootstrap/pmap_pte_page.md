# PTE page initialization and existing PTD inventory — 21G93

`pmap_pte_page.c` restores `pmap_init_pte_page@814105C..814122C`
and the existing-stock branch of `ptd_alloc@814E924..814EAC8`. The
kernel-pmap ledger helper follows its actual comparison and early `RET`.
Translation executes the real linear libsptm range-row algorithm; the lock
pop/unlock/preemption-depth path executes against the recipient Bus.

The source guide is Apple XNU `xnu-10063.141.1`,
`osfmk/arm64/sptm/pmap/pmap.c:6204` and
`pmap_data.c:1670,1801,1867`. PCs, instruction widths, constants and frame
layouts come from the actual 21G93 KC payload. The C uses structured algorithms
and never reads a target output, completed PTD record, or foreign runtime RAM.

## Producers and explicit ABI

`pmap_pte_page_check.py` starts with the raw software bootstrap input recorded
by `pmap_boot_data_check.py`. The original bootstrap's already-passed execution
is reused by checking every ordered read and replaying its writes against that
raw input; no old guest instructions execute again. Independently, the C runs
SecureDT initialization and `pmap_data_bootstrap` from the same raw tree, cold
declarations, mapping rows, and raw CC arena. Its independently generated PVH
table, PTD list/count, info offset and lock words feed its own consumer.

The earlier bootstrap stops at its real SPTM CPU-id dependency after producing
this stock. The new consumer uses a separately declared function ABI; this
scope does not claim to continue the outer arm_vm_init caller.

The consumer owns a separate raw A5 stack, explicit kernel-pmap record identity,
geometry records, `vm_first_phys`, and libsptm linear-range bounds. The geometry
input declares level3 mask `1FFFFFF`. No PTD or PVH bytes are supplied by those
inputs. The bootstrap produces PVH base `K+18002008`, free-list
`K+18008000`, stock629, and info offset `3B00`. It also produces lock0 and
lock type17. `K=FFFFFE0000000000`.

All89688 applicable bytes are compared, including the complete consumer stack,
its nested helper frames, the arena and globals. The ancestor bootstrap's
private compiler-frame range is the only excluded memory. Successful returns
compare X0, preserved X19..X29, signed X30 and SP; volatile helper register
values and NZCV are outside the exported known-state mask.

## Actual PAuth actions

Profile8 requires action17 `PACIBSP` and action18 `RETAB`. The action operand
is LR; its in/out word initially contains the instruction's SP modifier.
The Bus executes the original instruction word with explicit software APIB
keys, SCR/HCR/PSTATE/SCTLR/TCR inputs. These fixed public fixture constants
are not captured device keys. Unknown profiles stop before the entry PAC.

The sparse KC oracle has no native MMU tables. PC-independent PAC instructions
execute at a low physical instruction alias on a separate Unicorn MAX CPU
with EnIB enabled. Original LR/SP inputs and resulting signed LR/authenticated
PC are transferred directly. `RETAB` may expose the auxiliary CPU's subsequent
recipient-fetch exception after publishing its PC; that PC is retained without
replacement or target-based correction. The main oracle then executes the
actual KC recipient instruction. The C Bus creates its own separate PAuth CPU
from the same raw architecture inputs. This is an explicit software function
ABI, with native MMU and Apple hardware admission remaining outside the scope.

## Saved experiment and results

Evidence root:
`Q/pmap-pte-page-inventory/active-pac-v2/`, through its parent junction to
`G:/Hackergame/research/apple-research-results-20261212/pmap-pte-page-inventory/`.

Run from R under WSL `Codex-AppleResearch`, user `researcher`:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_pte_page_check.py \
  --output ../../pmap-pte-page-inventory/active-pac-v2 --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_pte_page_check.py \
  --output ../../pmap-pte-page-inventory/active-pac-v2 --reference-name C-v2
```

Targets were saved before compiling the C. `C-v2/checks.json` passes four
new scopes,44428 new original words, with no old passed guest execution:

| New scope | Words | Returns | Ordered accesses | PAC actions | Boundary |
| --- | ---: | ---: | ---: | ---: | --- |
| init then reuse same PVH |273|2|135|12|actual RETAB to110000|
| consume all629 then request one more |44074|629|22666|2519|actual allocation callee814CDE8|
| consumer current thread unknown |81|0|39|4|MRS814E940, wordD538D081|
| unknown PAuth profile |0|0|0|0|entry814105C, wordD503237F|

The first scope pops a PTD, decrements stock, initializes owner/VA/info/refcount,
publishes tagged PVH, and returns. Its second actual call reads that PVH,
reuses the same PTD and updates its VA without consuming another stock entry.
The inventory scope follows both implicit contiguous entries and the final
explicit null link, returns629 times, leaves root/count0, then unlocks and
calls the actual slow allocation callee. All scopes match ordered accesses,
RAM, PAuth events, known CPU state and pending-call arguments.

After these passing results, two source-only boundary refinements restrict
admission to profile8 and decode the allocation boolean as W23, matching
`CBZ W23@81410D4`. They do not change any tested input's behavior; no additional
checks were run after the parent requested completion without further checks.
`source-freeze/` saves the final four source files; `C-v2/reference.so` is the
tested build immediately preceding those two refinements.

## Precise next dependency

After stock exhaustion, `814EA34` issues `BL814CDE8` with X0 pointing to the
caller's stack output PA slot and X1 carrying the original allocation flags1.
No allocation success is synthesized. Implement the actual
`pmap_alloc_page_for_kern@814CDE8` producer and its real physical-page/zone
dependencies before extending this path.

The nonkernel ledger branch remains a strict dependency at813CAEC, and a
nonlinear libsptm VA reaches its real native-walker call8726880. Complete native
arm_vm_init/first_avail publication still requires connecting the outer caller;
native IO/DRAM, SPTM CPU-id and mapping producers remain upstream dependencies.
