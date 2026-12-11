# Same-reset thread factory, registry and current-stack adoption

Target: T8132 ANE `h16_ane_fw_leto_j7x.im4p.payload`, UUID
`ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`. The C algorithms consume the current
Bus through callbacks and use its actual heap, registry, ready lists, CPU
bank and stacks. Every result below has its own saved input and C output.

## Entries and actual production

`7c14` is the current-stack `System Thread` adoption path. Earlier startup
`a3988` creates a separate worker through `9b200` with entry `a3d18`, stack
size `800` and priority `3e`. Thus `7c14` is later than the first allocation
of a thread in this reset lifecycle; its registry already contains the worker.

| Original PC | Production |
| --- | --- |
| `7c14..7c30` | name `b46c0`, entry1, argument/stack/size0, priority1; call `9b200` |
| `9b20c..9b218` | option count/pointer0; actual factory `9b224` |
| `9b274`, `9b298` | aligned allocation requests `(8,b0)` and `(1,348)` through `9f6f4` |
| `9f328..9f360` | current guard, heap mutex and actual allocator checks |
| `9b2e8..9b354` | current-stack literal/size, poison and record initialization |
| `9b358..9b3c8` | accounting allocation, constructor context and optional TPIDRRO publication |
| `9b5f4..9b61c` | 64 ready-list heads, when this lifecycle needs initialization |
| `9b3e0..9b470` | registry lock, real growth, ID publication and unlock |
| `9b474..9b59c` | ready membership, callback initialization, current publication and accounting |
| `9b6c0..9b764` | later request guards and SVC, when reached |

The constructor context's `SP/ELR/SPSR` is constructor output. A future live
exception must save the running Frame separately. This reset uses its own
explicit CurrentEL4 profile and original SPSel0, with live DAIF. The previous
independent SPSel1 component contributes code only.

## C interfaces

All entry points are declared in `mmu_runtime_thread.h`. Memory reads observe
initial RAM plus preceding C writes; `backed` validates complete accesses.
Private C function-stack emulation is outside the RAM prediction scope;
cached original-word/Unicorn checks cover complete CPU/SIMD/live-stack state.

- `runtime_thread_reference(registers,sp,currentel,spsel,daif,read,write,backed,result)`
  retains the original nine-word result ABI and the fixed `7c14` producer.
- `runtime_thread_factory_reference(arguments[6],return_pc,currentel,spsel,daif,...)`
  shares the same real `9b200` algorithm for name, entry, argument, stack,
  stack_size and priority. Nonzero size allocates/poisons an owned stack when
  needed. Size0 adopts the init stack only while current is sentinel4.
- `runtime_thread_factory_with_architecture(...,action,opaque,result)` adds
  mandatory callbacks at actual algorithm points: CurrentEL MRS `9b3a0`,
  DAIF MRS `9466c`, DAIFSet `94670`, DAIFClr `94708`, and TPIDRRO `9b3c8`.
  MAPPER_MRS8 carries the original word; DAIFSet/Clr carry the immediate.
- `runtime_thread_control_reference(receiver,command,argument,return_pc,daif,...)`
  covers actual `9bc20` command9: registry resolution under `50a5a0`, TEXT
  branch table, scheduler lock and record+2b update. Other commands stop at
  their selected branch; nonzero thread callbacks stop before `9bde8`.
- `runtime_thread_registry_reserve(count,return_pc,daif,...)` executes `9c350`
  through the existing `9b170` growth helper, real heap/free, original memcpy,
  zeroing and locked publication. THREAD_DC_ZVA10 delegates `93588` to this
  Bus's declared geometry and backing rules.
- `runtime_thread_accounting_resume94644(registers,sp,daif,...,result)` is the
  new direct continuation described below; it consumes the saved live Frame.

Status100 reports missing RAM with precise address/width;103 is the actual
missing CNTPCT at `94644`;104 is an absent architecture operation. Earlier
committed writes remain in the supplied Bus. Unsupported/assertion branches
retain their actual instruction boundary.

Large zeroing uses the Bus's DC ZVA implementation. Registry copy preserves
`936d0` load/store grouping and overlapping tails. The aligned malloc wrapper
retains its power-of-two, overflow, over-allocation and tag rules. No allocation
result or callee-write receipt supplies a successful operation.

## Actual earlier worker and registry results

The following are accepted earlier results, retained without rerunning them:

| Evidence directory under `Q/ane-mmu-runtime-thread` | Checked scope/result |
| --- | --- |
| `worker-factory/checks.json` | actual stage39 `9b200` to first `a39f0` fetch;697 normalized writes and6348464B RAM; thread `d8ac0`, context `2000583c90`, current4 |
| `worker-factory-architecture/checks.json` | same cached function with five real architecture callbacks; full values/inputs/events/domain match |
| `registry-reserve/checks.json` | stages42+43 `9c350` to first `8588` fetch;298 normalized writes,6348464B RAM,33 architecture actions including30 DC ZVA |

The worker ABI is `[cda94,a3d18,da1d8,0,800,3e]`, CurrentEL4/SPSel0/DAIF2c0.
Its private constructor leaves current4 and skips TPIDRRO publication. The
five architecture actions are CurrentEL plus two IRQ-disable MRS/DAIFSet pairs.

The reserve input is actual W0=100hex=256. It acquires `50a9c8`, uses the
existing `9b170` algorithm and `50a5a0` publication order, allocates table
`2000582c60`, copies the eight old entries including worker ID0, zeros248 new
entries and frees old table `d8a30` through the real heap algorithm. Final
DAIF200. The saved C receipt retains the original DC ZVA byte log; checker
normalization only groups each explicit operation's eight-byte beats.

`Q/ane-mmu-runtime-service-table/complete/checks.json` separately covers the
complete actual `a3988` caller through factory, priority, command9 and guarded
return8564:761 ordered writes,6348472B scoped RAM and20 architecture actions.
It creates the72B service record, publishes `50ab00=d8ac0`, sets priority3f,
updates record+2b from1 to2 and clears the actual protection byte `50ac29`.
Later registry reservation is outside that caller's C scope.

## Actual current-stack prefix

`Q/ane-mmu-runtime-thread/adopt/original-checks.json` contains the actual
reset adoption stages. The first two execute1290 new original words with
complete Unicorn checks:632 from7C14 to9B2E8/error1/D4120, then658 from the
admitted literal to94644/error3/D53BE028. The first strict target is preserved.

`--resume --cold-file-constant` calls the shared proof helper for only the
actual D4120 slot. Its8B unpatched file valueDAA70 names this image's init
stack; size10000 comes fromB0170. The proof establishes same UUID, S_REGULAR
`__DATA,__const`, no relocation, current Normal leaf and no covering writer.
Its explicit cold-file profile leaves native loader patch state unknown.

`Q/ane-mmu-runtime-thread/adopt-prefix/checks.json` records
`PASS_SAME_RESET_CURRENT_STACK_ADOPT_PREFIX_C`:224 normalized ordered
nonstack stores,6348464B complete nonstack RAM and all10 actual architecture
actions match. Full architecture values, inputs, events and domain match.
The produced thread isD8948, context/TPIDRRO2000572110, currentD8948,
DAIF2c0. C returns strict103 at94644 without consuming a counter observation.
Its FIQ branch executes actual A4E40 MRS DAIF/A4E44 DAIFSet1 callbacks.

`--adopt-prefix` permanently selects only `actual-runtime-thread` and
`actual-runtime-thread-constant-d4120`; appending later stages leaves this
checked scope fixed. Its input is7C14.initial_ram plus the admitted file slot.

Command: `python research/ane_ap_notify/mmu_runtime_thread_check.py
--adopt-prefix --targets ../../ane-mmu-runtime-thread/adopt
--output ../../ane-mmu-runtime-thread/adopt-prefix`.

## Actual first-current accounting continuation

`actual-runtime-thread-counter-2-94644.json.gz` starts at94644,LR=A4CF0.
The caller isA4BA8(event1), first-current accounting, viaA4CEC. Root declared
one independent non-native observation100000100. The new205 original words
pass full Unicorn checks; actual adoption now totals1495 original words.

`runtime_thread_accounting_resume94644` starts directly from this saved Frame
and its initial RAM. It embeds the existing `mmu_runtime_timer.c` and
`mmu_runtime_timer_accounting.c` algorithms under private export names, keeping
the standalone thread build and allowing a link beside service_table's timer.
The real timer C consumes action8/CNTPCT and reads signed-offset fields from
the actual timer object. Its adjusted result is calculated from these inputs.

The original event2/4 accounting writesD8A30+0/+20 to100000100, increments
+18 from0 to1, then publishes50AB18=D8A30 and50AB20=1. The live A4BA8 stack
supplies FIQ/IRQ restoration flags and the factory's saved thread/lock state.
The algorithm executes A4E24 MRS DAIF/A4E30 DAIFClr1, returns into the factory
and clears its scheduler lock at968EC. Its IRQ-restore path then calls94644
again via946FC,LR=94700: active IRQ-accounting end needs a new observation.

`Q/ane-mmu-runtime-thread/accounting-resume/checks.json` records
`PASS_SAME_RESET_FIRST_CURRENT_ACCOUNTING_CONTINUATION_C`:6 normalized ordered
nonstack writes,6348464B complete nonstack RAM and3 successful architecture
actions match. Full architecture bank/inputs/events/domain match. Counter
position advances1 to2; the next missing read leaves architecture unchanged.
FinalDAIF280, strict103/94644. C output was saved before comparison. New guest,
Unicorn, constructor and parent-prefix executions are0.

Command: `python research/ane_ap_notify/mmu_runtime_thread_check.py
--accounting-resume --targets ../../ane-mmu-runtime-thread/adopt
--output ../../ane-mmu-runtime-thread/accounting-resume`.

## Remaining execution boundaries

The next `94644` read has no independent observation. First live SVC remains
pending. Event trace transport and previous active-range branches beyond the
captured continuation retain strict boundaries. Other thread commands and a
full native startup/IRQ provenance remain outside the checked function scopes.

When reached, `mmu_runtime_traps.enter_svc(arch,frame,word,profile)` uses
`armv8.0-aarch64-el1t-no-routing`. VBAR, active SP and exception stack bank
must be produced in this Bus. CurrentEL4/SPSel0 returns1 from94754; the later
request guards inspect actual incoming DAIF, `50ac29` and record+2a before SVC.

Runner build precedes restore to avoid stale same-path dlopen bindings.
`--oracle-only` checks only new `runtime_thread_stages`; inherited peripheral
rows stay cached. `--cached-reference` consumes saved C output after checker
changes. Static preparation's9104-word bind/unsupported0 result is recorded
in `preparation-build.log`; it executed no guest.
