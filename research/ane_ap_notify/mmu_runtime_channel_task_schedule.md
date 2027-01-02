# Actual TaskPool scheduling and semaphore handoff

Input is the saved same-reset `ane-channel-task-publish/actual-TaskPool-publish.json.gz`
at `9B764`, with the original live TaskPool caller stack. The inherited CPU
bank, routing profile, ready queues, file declarations and finite counter plan
are consumed directly. This scope adds no memory, hardware observation,
allocation result or successful callee service.

`ane-channel-task-schedule/source.json` lists the fifteen saved stages. Every
stage saves its complete initial/final Frame, RAM, architecture, Device state
and ordered accesses before C or Unicorn comparison. Each SVC/ERET is a
separate saved architectural transition; ordinary original words run between
these transitions. `checkpoint.json.gz` is the final resumable Bus.

The actual path is:

1. SVC saves System Thread `D8948`; the real selector chooses new priority-47
   Task `200056A518`, and ERET enters its `9C254` trampoline.
2. Actual `38738` initializes the record's six accounting pairs through the
   existing `A4490/A46EC` algorithms. Its real semaphore wait installs the
   stack-backed wait record, sets mode 3, removes the Task from the ready queue
   and requests SVC.
3. The selector restores System Thread to `9B768`. Its retained `9BC20` caller
   unwinds to `3867C`, then actual `38994 -> 9A97C` posts semaphore
   `200069C2B8`. The pointer-bearing post path clears the semaphore and Task
   wait pointer, inserts the Task in ready queue 47, changes its mode to 0 and
   requests preemption.
4. A third actual SVC/selector/ERET restores the Task to `9B768`. Its real wait
   epilogue returns through `9AC44/387D8`, then tail-calls the original
   caller-provided callback `11F2C`.

The final component boundary is **before `11F2C`, error 0**. This is a callback
handoff, not a hardware fault or completed callback. The original independent
request ABI used the existing pool as its opaque context. Connecting a real
channel worker requires that worker's actual channel input and callback
implementation. System Thread's outstanding post remains saved in its own
context `2000572110`, ELR `9B768`; the outer `38268` caller has not returned to
`7CAC`. No synthetic scheduler return is used to force that return.

## C APIs and comparison

`mmu_runtime_channel_task_schedule.h` exposes the real SVC/ERET/context/selector
composition, plus `runtime_channel_task_start_wait`,
`runtime_channel_task_caller_post` and `runtime_channel_task_wait_return`.
All APIs use the current caller's `mapper_bus`; architecture operations use
that Bus's actual bank and remaining counter observations. Unsupported reads,
writes or branches retain their PC/address/status.

The C implementation directly reuses the existing environment accounting and
worker/terminator IRQ, lock, ready-remove and scheduler algorithms. The new
pointer-bearing post executes actual CAS, queue insertion and ready-state
logic, with serialized single-PE access semantics.

`C-checks.json`: fifteen PASS stages. SVC/ERET compare full Frame and known
banks. Context, selector, post and wait-return compare their predicted Frame,
RAM, architecture and ordered accesses. `38738` uses the established accounting
function ABI: its callee-private stack and volatile GPRs are excluded from C
outputs. Its complete nonstack RAM, architecture, ordered accesses, final SP
and escaped 16-byte wait record are compared. The real Task stack's VA and PA
extents are derived from its own `+38/+40` fields and current page tables.
Unicorn independently compares all ordinary-stage Frame/SIMD/RAM outputs.

`original-checks.json`: **6,260 new retired original words**, nine ordinary
stages, all PASS; six SVC/ERET transitions additionally pass the independent C
architectural model. Existing factory 4,383 and publication 634-word inputs
are not replayed. Counter observations advance from 133 to 173 of the inherited
1,055 finite samples; Device state is unchanged.

`final-task-state.json`: record `2000688150` still names the actual Task and
registry ID 3; semaphore value 0, Task mode 0, priority 47, wait pointer 0;
ready mask `800000000003`, ready count 3.

The first failed C result is retained as
`diagnostic-starter-wrong-getter-pc-C.json.gz`: its value was right but its
current-ID read was attributed to `9C194` instead of original `9C190`.
The corrected C input passes; original guest stages were not repeated.

Commands run from the repository, using the existing WSL Python environment:

```text
python -B research/ane_ap_notify/mmu_runtime_channel_task_schedule_check.py --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_task_schedule_check.py --continue-task --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_task_schedule_check.py --resume-cycle --cycle 2 --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_task_schedule_check.py --resume-cycle --cycle 3 --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_task_schedule_check.py --compare-only
python -B research/ane_ap_notify/mmu_runtime_channel_task_schedule_check.py --oracle-only
```

Saved stages and C/oracle results are cached individually. Restoring
`runtime.restore_checkpoint(payload, artifacts, result_directory)` loads the
final checkpoint without guest execution; `svc.Architecture(source['words'])`
restores its existing architecture state for another explicit exception cycle.
