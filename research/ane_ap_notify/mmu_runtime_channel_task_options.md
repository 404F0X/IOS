# Same-reset TaskPool option-aware thread factory

The retained TaskPool request now executes the actual `9B224` factory and
returns naturally to its original caller at `38644`. The new thread is
`200056A518`. Its allocator, stack fill, context construction, thread
registry publication, IRQ/accounting and option stores are computed from
the same reset Bus that produced TaskPool `200068F948`.

Input is exclusively the saved
`ane-channel-task-factory/actual-task-request-target.json.gz` final state.
The ordinary TaskPool request and reset/CEnvironment ancestry are cached;
no constructor or already passed prefix is rerun. The existing counter
observations advance from position 126 to 128. No RAM, hardware values,
allocator returns or successful callee services are added.

The original `38268/383A0` caller's real option lists are consumed without
substitution. `9B3D4` loads the parallel values pointer from incoming SP;
`9B490..9B52C` walks kinds, values and the original signed branch-offset
table at `9B624`. For this actual request:

* Kind `0A` reads the 16-byte value at TaskPool+C0 and writes it to
  thread+90. The actual pair is `37D30,200068F9B0`.
* Kind `0B`, value zero, reads thread+30 and clears bit zero by the real
  `9B4F0/9B51C` path.
* Kind `0D` consumes its `FFFFFFFFFFFFFFFF` value and takes the original
  no-write dispatch branch.

The implementation also binds the visible kind 6, 9, 11 and 14 dispatch
semantics. Kind 14's `9C4BC` callee and allocation/registry failure cleanup
remain strict where no actual implementation has been connected; these
branches were not exercised in this batch.

`mmu_runtime_thread_factory.c` reuses the recovered heap, context,
registry, clock, synchronization and IRQ/accounting algorithms from the
existing thread/environment pool code. Its common body preserves their
original instruction PCs; the new variant restores the option-aware
entry's list traversal. Serialized single-PE profile 1 is explicit.

Result: 4,383 new original instructions pass raw Unicorn with complete
GPR/SIMD/SP/PC/NZCV, RAM, architecture and ordered writes. Independent C
matches 1,139 ordered non-stack beats and all 6,348,464 bytes of non-stack
RAM, complete architecture and the actual returned thread. Three actual
allocations are computed; successful callee services are zero.

Evidence is in `Q/ane-channel-task-options/`: `experiment.json`,
`input.json.gz`, `actual-option-aware-factory.json.gz`, `C-target.json.gz`,
`checks.json`, and `original-checks.json`. The target was saved before C
execution. Its final Frame retains the original TaskPool caller stack at
`38644`; subsequent TaskPool record publication and channel initialization
are the next scope.

APIs:

* `runtime_thread_factory_options_reference(bus,args8,incoming_sp,return_pc,
  daif,profile,invoke,opaque,result)` keeps the actual X0..X7 and stack ABI.
* `runtime_channel_task_options_reference(bus,registers31,sp,daif,profile,
  invoke,opaque,result)` consumes the captured request directly.
* `restore_saved_factory(payload,artifact_root,directory)` in the new
  checker restores this final Frame/Bus plus the existing code binding
  without executing guest instructions.

Only the new scope runs with
`python -B research/ane_ap_notify/mmu_runtime_channel_task_options_check.py`.
`--oracle-only` checks the retained target under raw Unicorn;
`--cached-reference` compares the saved C output.
