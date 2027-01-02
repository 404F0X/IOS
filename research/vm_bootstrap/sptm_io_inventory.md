# Normal boot I/O inventory prefix

`vm_sptm_io_inventory(bus, base, entry, input, boundary, result, out)` uses the
existing `sptm_boot_allocate_state`/`mapper_bus`. Its result layout is declared
in `sptm_io_inventory.h`: pending call first, ordinary stop/access/action fields,
allocation/publication/Q0 counters, last allocator output fields, then status
and returned. Input and output may be the same state object. All RAM, register
values, MMU roots and architectural decisions come from the caller.

## Implemented original words

Target: `firmware/sptm.t8132.release.im4p.payload`; fileoff=offset-0x4000.

* Main74FB8/74FBC loads X0/X1 from `[X21+8]`/`[X21+16]` and X2 from
  `[X20+0x9A0]`. BL74FC0 sets the real LR74FC4 and enters89ED8.
* 89ED8..89F4C executes PACIBSP, the original 0xE0 frame and six STP spills,
  phase guards, X1 alignment/physical-width guards and loop setup.
* Each of ten iterations executes the real BL87334 at89F70 (kind1) and89F80
  (kind0x23). It translates the second returned page through the current
  phase-selected region scan/linear mapping and writes the resulting VA into
  `S+592D8 + index*8` at89F54. X19 increments and CMP sets actual NZCV.
* 89FE8..89FF4 allocates the extra kind1 page. 89FF8..8A000 loads the live
  ADT pointer from S+589A0 and takes the actual null/error branch if zero.
* Default boundary is8A004, before STUR XZR. Optional execution of8A004 writes
  zero at `[X29-0x58]` and stops at8A008. ADT parser setup is the next scope.

The implementation keeps an explicit PC for every instruction, not an ISA
decoder. Every implemented PC is a reentry/boundary. Status0 means the supplied
boundary was reached before its instruction; this prefix has not returned from
89ED8, so `returned` stays0. A whole fresh prefix is expected to publish10 rows
and finish21 actual allocations. Per-invocation counters count work in that call.

## Dependencies and strict stops

Link `sptm_io_inventory.c`, `sptm_cpu_page_allocate.c`, `sptm_boot_allocate.c`,
`sptm_boot_restrict.c`, `sptm_permissions_tlb.c`, `sptm_page_permissions.c`, and
`sptm_tlb_dispatch.c`. Add target word bindings for `[74FB8,74FC4)` and
`[89ED8,8A008)` alongside the existing allocator/helper ranges.

The only new action is PACIBSP89ED8, kind17/raw D503237F, operand=incoming LR,
initial `*value=SP`, callback output=signed LR. All allocator maintenance and
PAuth callbacks retain their existing conventions. No MRS/MSR/domain/root
projection is added. The caller owns Q registers; `q0_zeroed=1` records an actual
completed allocation's existing bzero behavior.

Read dependencies are the actual caller addresses above, S+A53F8 phase,
S+A5A58 and its current rows (physical/virtual/pages at S+A5A60/+68/+70,
stride24), S+5BB40/S+59220 on the linear branch, S+589A0, and the existing live
allocator pools/metadata/page tables. This module installs no cold bytes.

An absent mapping reaches the original BL89F50 to8D558 with X30=89F54 and a
pending X0 call. This helper is an explicit external boundary. Error branches
stop at8AD78/8AD94/8ADB0/8ADC8/8ADE0 with the branch-produced frame. Missing
RAM/actions/GPR/SP/NZCV stop at the consuming instruction. Callee-save spills
write raw caller representations while retaining unknown bits in the GPR mask;
MOV propagates knownness. Other semantic consumption requires known inputs.

Boundary87334 stops after the real caller BL with its pending call and LR.
Reentry87334 accepts LR89F74/89F84/89FF8 and runs the original composed
allocator. That API has no interior-PC boundary; requests inside it stop at
87334 with status4/pending instead of executing beyond the requested point.
Nested failures export the deepest actual state/pending call.

## Local API validation

`Q/sptm-io-inventory-api/checks.json`: `PASS_IO_INVENTORY_API`,20 assertions.
The generated harness/build receipt are saved there. It links every real
dependency with `-Wall -Wextra -Werror` and checks boundary-before-consumption,
exact main loads/LR, denied PAC, typed prologue spills, each early guard, loop
setup and both allocation-call boundaries, fragmented/linear publication,
translation fallback LR/pending, tenth-row transition, null ADT, optional STUR,
unknown flags and refusal to skip an allocator interior boundary. It executes
zero allocator calls and zero guest instructions. The main integration owns
the actual BootArgs,21 allocations and full RAM/CPU comparison.

## Physical-main integration

`sptm_io_inventory_check.py` takes the 74FB8 checkpoint after CPU.started.
The two loads supply 0x3000000000, 0x10000000 and the same ADT wrapper later
reloaded at 89FFC. The inherited controls use the m1n1 software model.
Each actor executes 21 allocations on its own pool and publishes ten distinct
VAs. The eleven kind-1 restriction writes at 87908 update their reference
counts at 87918. The ten kind-0x23 writes at 87820 follow the generic path.
Pool usage increases from 100 to 121. The original executes 38,002 words.
The two sides agree on 46,702 ordered accesses, 392 architecture events,
2,474,858 mutable bytes and the known CPU state at 8A004. The live 0xE0
frame remains allocated for the directory lookup.
See `Q/sptm-entry-slot-cpu/io-inventory/C-v1/checks.json`.
