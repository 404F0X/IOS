# Actual reset SVC scheduler and context restoration

Target T8132 ANE image UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`.
The sole input is `Q/ane-mmu-runtime-thread-svc/actual-SVC-schedule.json.gz`,
its initial Frame/RAM/architecture and already-declared finite counter ledger.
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
conditional9C49C, active event/trace and other exception/return modes retain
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
