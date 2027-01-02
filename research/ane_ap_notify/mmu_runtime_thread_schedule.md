# Actual reset SVC scheduler and context restoration

Target T8132 ANE image UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`.
The first scope uses `Q/ane-mmu-runtime-thread-svc/actual-SVC-schedule.json.gz`,
its initial Frame/RAM/architecture and already-declared finite counter ledger.
The later second-switch scopes use `Q/ane-mmu-runtime-worker-switch` and
select their final cached stage explicitly with `--last-stage`.
The scope starts92C70 after this Bus's real SVC context save and stops before
92D60 ERET. Later main checkpoints and post-ERET state are comparison-external.

Hypothesis: actual947EC uses the ready mask/heads and current record in this
Bus, updates accounting/current and restores the selected context exactly.
The C result is accepted only if complete ordered nonstack reads/writes,
all nonstack RAM, all31 GPR/32 Q/SP/PC/NZCV and architecture state match the
saved original target. The checker saves its input and C output first.

`runtime_thread_schedule_reference(mapper_bus*,initial_frame,daif,result*)`
accepts the real92C70 Frame withX19=15hex andX20=0. Bus callbacks carry original
instruction PCs; paired/vector accesses use consecutive <=8B scalar beats.
Private C call-stack storage is outside this function-ABI prediction, while
the saved original/Unicorn result covers complete native stack execution.

The code reuses `mmu_runtime_timer.c`, its accounting-phase/start/end code and
`bootstrap_scheduler.c` context decoding under private export names. Its
generic A4B74 range close is the same source algorithm applied to A4F24's
actual +0/+20 argument. Priority selection reads only the actual selected
head after calculating the highest mask bit. No thread ID, pointer, callee
return, RAM or architecture bank comes from an earlier independent Bus.

The function executes real scheduler-lock/IRQ transitions, accounting events2 and1,
current/TPIDRRO/CONTEXTIDR publication and92C90's original restore access order.
Architecture operations use current callbacks; unknown bytes/registers,
active event/trace and other exception/return modes retain
precise strict boundaries. The original native IRQ history stays separate
from this actual synchronous SVC path. ERET is left for the architecture bridge.

Command: `python research/ane_ap_notify/mmu_runtime_thread_schedule_check.py`.
It consumes only the fixed schedule target and executes no Native/Unicorn or
old C scope. `--cached-reference` reuses the saved C result for checker fixes.

## Result

`Q/ane-mmu-runtime-thread-schedule/checks.json` records
`PASS_SAME_RESET_SELECTOR_CONTEXT_RESTORE_C`. The independent C's first run
matches167 normalized ordered nonstack read beats,32 ordered nonstack stores,
6348464B complete nonstack RAM and26 architecture actions. Complete values,
inputs, event sequence and translation domain match. All31 GPR,32 Q,SP,PC and
NZCV match the saved target's final Frame. Device state remains unchanged.

The ready inventory selects workerD8AC0 from currentD8948 and reads its real
context2000583C90. Two accounting calls consume only100000400/500, moving
counter position4 to6 in the7-entry ledger;100000600 remains available.
The restore produces ELR9C254,SPSR4,SP_EL02000583C80,CPACR300000,FPSR/FPCR0
from this selected context. Final handlerSP=EBA70,DAIF2C0,NZCV6,PC92D60.

`input-target.json.gz` and `C-target.json.gz` were saved before comparison.
New guest,Unicorn,parent-prefix and old-C executions are0; allocator-return
services and callee-write replay are0. ERET has not been executed by this
component. On strict failure the result reports the real operation boundary
separately and retains the input Frame; only completed1 supplies a restored
Frame. The following ERET/worker path belongs to the same-Bus architecture
bridge and later actual targets.

## Second switch and the system-thread deadline callback

The actual second selector chooses the already saved system threadD8948.
Its9C49C callback reads the current interval50AC38 and calls9CB84. C uses
the same timer conversion implementation through the actual clock vtable,
takes the deadline-list lock50AAC8, computes the deadline from a fresh tick,
and performs9C85C's actual linked-list removal/insertion. The empty list's
DA248/DA250 head/tail become the real recordD9E30. DA328 command3E withX2=1
executes its actual return branch and supplies no timer/readback value.

The new prefix result is
`Q/ane-mmu-runtime-worker-switch/C/schedule-actual-SVC-schedule-code-9c49c/checks.json`:
54 ordered nonstack reads,24 writes,6348464B complete nonstack RAM and13
architecture operations match. Its two current counter observations1300/1400
advance position13-to15; the next94644 at returnPC9C93C is strictly missing.
The completed Frame contract remains false at this function-ABI boundary.

9C968's first configuration now produces the real callback pointer9CA84 and
argument0 in DA328, compares one-unit conversions from both current clocks,
and calls the actual944C8 arm algorithm when their units agree. The latter
computes remainder/limited TVAL, disables/restores IRQ using real accounting,
and emits each CNTP_TVAL/CTL MSR and DSB through the current architecture.
The unequal-clock9E098 fallback retains its original strict entry after the
actual conversion. The9CA84 asynchronous IRQ handler is outside this path.

For a later explicit counter admission, the checker starts from the original
first bank unchanged. It waits for the actual94644 read with the old ledger
at position15/exhausted, checks complete equality with the preserved strict
architecture, then installs only the following stage's declared input ledger.
Its input artifact records that stage/Frame/profile before C execution.
It never uses later RAM, returned values or write sequences as inputs.

The complete new case is
`Q/ane-mmu-runtime-worker-switch/C/schedule-actual-SVC-schedule-counters-4/checks.json`:
**200 ordered nonstack read beats,45 writes,6348464B full nonstack RAM and38
architecture actions** match. All31 GPR/32 Q/SP/PC/NZCV, the complete bank,
event order, input ledger and translation domain match at92D60. The selector
restores D8948/context2000572110, including its own suspended ELR9B768.
The counter ledger moves13-to17: old1300/1400 are consumed first, the16 new
explicit software samples are admitted only at the actual exhausted read,
and only1500/1600 are then consumed;14 declared samples remain available.

The deadline is computed from the actual interval2710 and current48MHz clock
conversion. The C algorithm produces the D9E30 list links, timer callback
9CA84/argument0, matching-unit flags and every CNTP_TVAL/CTL write and DSB.
No IRQ delivery or timer status readback is supplied. This new full C input
was executed once; the earlier strict-prefix and first-switch inputs stayed
cached. The separate architecture bridge's ERET result is recorded by the
root/clock runner and is outside this component's92D60 stop boundary.

New full-case checker selection:

```text
python research/ane_ap_notify/mmu_runtime_thread_schedule_check.py --targets ../../ane-mmu-runtime-worker-switch --output ../../ane-mmu-runtime-worker-switch/C/schedule-actual-SVC-schedule-counters-4 --last-stage actual-SVC-schedule-counters-4
```
