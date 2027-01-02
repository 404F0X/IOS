# TaskPool task-request front end on the retained reset Bus

`runtime_channel_task_factory_reference` executes the target `38268` wrapper
and `383A0` TaskPool method. It consumes the current Bus's real TaskPool,
ring, records, heap, locks and CPU state through `mapper_bus`. Profile 1 is
the explicit serialized single-PE function ABI. Unresolved callees produce
`pending` with actual arguments, return PC and current effects retained.

The target was saved before independent C comparison in
`../../ane-channel-task-factory/`. The ancestor is the already completed
`ane-mmu-runtime-environment-return/checkpoint.json.gz`; its real
`5087A0 -> 200068F948` TaskPool was restored on that same reset branch.
The earlier finite channel component Bus was not used for these calls.

Two new calls passed 688 original instructions under Unicorn, complete
Frame/RAM/architectural comparison, and the independent C reference:

* Ordinary request: 553 instructions, actual queue dequeue and one real
  aligned allocation. Record `2000688150` and stack `2000682F70`, length
  `1800`, were computed by the target algorithms. The original `38618`..
  `3863C` stores produced all three option kinds and the parallel values
  on the actual caller stack. C matched 103 ordered non-stack beats,
  6,348,464 bytes of non-stack RAM, all architecture state, the escaping
  option stores, SP and the complete eight-register callee ABI at `9B224`.
* The target's reserved-name literal returned zero at `7CAC`: 135
  instructions, 20 ordered non-stack beats and the same complete RAM scope.

`priority=20`, stack units `180`, callback `11F2C` and flag 1 are the actual
`11DA4` caller's immediate parameters. Name/context are explicitly the
existing TaskPool name/object for this independent method ABI, rather than
an inferred native channel instance. No new RAM backing, counters, MMIO
observations or allocator-return services were supplied. Existing ancestor
instructions and constructors were not re-executed.

The successful ordinary request is saved before the option-aware thread
factory `9B224`, with real LR `38644` and real options still in RAM. C
reports status 4 and that exact pending call. The existing recovered
`ep_thread_factory` is the option-free `9B200` path; its option handling
must be extended before this request can produce a thread and complete
the remaining TaskPool publication. Statements below `38644` in this
reference preserve exact unresolved callee ABIs; they have not executed
in this batch. No completed task or resumed channel is claimed.

Artifacts: `experiment.json`, `source.json`, `*-input.json.gz`,
`*-target.json.gz`, `*-C.json.gz`, `checks.json`, `*-oracle.json`,
`original-checks.json`. Main source binding is pure Text
`38268..38738` plus `A00CC..A00F4` and the reused target helper bindings.
The TaskPool constructor and original reset ancestry remain cached.

Reproduce only the new calls with
`python -B research/ane_ap_notify/mmu_runtime_channel_task_factory_check.py`.
`--oracle-only` compares the saved targets with raw Unicorn;
`--cached-reference` compares saved C outputs without another C invocation.
