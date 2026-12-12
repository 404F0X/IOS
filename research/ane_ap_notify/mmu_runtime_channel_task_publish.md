# Retained TaskPool caller publication

The saved option-aware factory return now continues from the actual `38644`
Frame. It stores thread `200056A518` and the real registry ID 3 into the
original record `2000688150` at +48/+50. `38820` consumes this Bus's
TaskPool+54 byte and takes its original disabled-debug early return.

The actual `9BC20` command 4 resolves that thread through the current
registry, changes requested/effective priority 1 to `2F`, unlinks it from
the old ready queue and inserts it into ready queue 47. Queue head/tail,
bitmap and count writes follow `9BA40/9B66C`. The owner-priority list at
`D9E08` is read by the real `9B9E4` algorithm. Real scheduler/registry locks
and active IRQ accounting execute against the same CPU, thread and timer
state throughout.

The new scope reaches the actual scheduling `SVC` at `9B764`, opcode
`D4000001`. Original TaskPool/wrapper stacks and the unretired SVC Frame are
retained. The subsequent `38994` semaphore post, constructor unwind and
return to `7CAC` await this scheduling transition. The task function has
not returned.

Evidence in `Q/ane-channel-task-publish/`:

* `actual-TaskPool-publish.json.gz`: target saved before C; 635 original
  fetches including the unretired SVC; 634 retired instructions, entry
  `38644`, strict `9B764`.
* `C-target.json.gz` / `checks.json`: independent C matches 123 ordered
  non-stack beats, every byte of the 6,348,464B non-stack RAM scope, complete
  architecture and exact strict status/PC/opcode.
* `original-checks.json`: raw Unicorn validates complete GPR/SIMD/SP/PC/NZCV,
  RAM, ordered writes and architecture on this new scope only.

Existing counter observations advance 128 to 133. New RAM, hardware
observations, allocator/callee-return services and replayed factory words
are all zero. The input is the same reset
`ane-channel-task-options/actual-option-aware-factory.json.gz` final state;
the earlier 4,383-word factory is not re-executed.

`runtime_channel_task_publish_reference(bus,registers31,sp,daif,profile,
invoke,opaque,result)` accepts the retained factory-return ABI. Result
`value` is the produced thread, `resource` its TaskPool record, and the
pending SVC result is status 3 / stop `9B764` / missing `D4000001` /
returned 0. Profile 1 is serialized single PE. Shared heap/thread/IRQ/
accounting algorithms are included from the recovered implementation;
the added priority traversal and ready-queue writers are actual target
algorithms. Other unexecuted debug/priority branches retain strict callee
interfaces.

The saved target can be restored without execution through
`mmu_runtime_environment.restore_checkpoint(payload,artifacts,
Path('../../ane-channel-task-publish'),'actual-TaskPool-publish')`; its
source and `map-0` binding are local. The checker supports `--oracle-only`
and `--cached-reference` for retained outputs.

Retained diagnostics: `diagnostic-unbound-entry-38644.json.gz` is the first
binding attempt, missing the caller window at entry, with zero retired
instructions. The corrected binding adds that established pure Text range.
`diagnostic-known-ready-callee-strict-C.json.gz` and its difference receipt
retain the first C comparison which stopped at a known ready-list helper;
that helper was connected and only the failed new C scope was rerun.
