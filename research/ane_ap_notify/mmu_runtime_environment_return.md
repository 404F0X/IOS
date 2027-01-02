# Same-reset Task/Environment continuation

`runtime_environment_return_reference` consumes the real restored System
Thread Frame at `9B768`, its live saved stack, and the current Bus. The input
comes from `ane-mmu-runtime-task-switch/actual-ERET-transition.json.gz`, carried
as the initial state of the new saved return target. It differs from the
earlier standalone System Thread return to `7C34`.

The executable C first calls the existing full-Frame scheduler/IRQ-accounting
return algorithm. Its actual saved return address is `9DD48`. The continuation
then reads the original escaped wrapper/Task/Environment stack pairs and runs:

- `9DD48`: publish the real thread at the worker, unwind to `9C5D8`.
- `9FF30`/`9C610`: actual once/queue initializer, two current-heap allocations,
  and `9DF50` callback registration with real lock/list/signal operations.
- `37C6C`: Task callbacks/resource fields and `5087A0` publication, then the
  saved Task constructor epilogue to `1DD28`.
- `1DD28`: publish the Task in `environment+80`, acquire a semaphore through
  the actual `3464C` algorithm, publish `5085C0`, post it through actual
  `9A97C`, and unwind the Environment frame to `7CAC`.

The reused pool and Environment `.c` files are compiled inside this new
translation unit to access their existing once/registration helpers. They
must not also be linked separately. The original `thread_return.c`,
`object_registry.c`, `environment_hooks.c`, `sync.c`, and `timer.c` are linked
normally. No earlier C result, completed RAM, pointer return service or
saved output is a model input.

## ABI

Byte callbacks and scalar `mapper_bus` callbacks share the same live memory.
The byte interface consumes the actual escaped stack pairs, including saved
Task/environment receivers and return addresses. The first scheduler return
keeps its full Frame model. After `9DD48`, private helper stack temporaries
are C locals; the promised final registers are `X0`, `SP`, `PC`, and
`X19..X30`. Private clobbered registers, SIMD and NZCV remain in the original
word/Unicorn check. The caller-private `SP+8` semaphore output is represented
by the pool algorithm's returned resource; saved frame pairs are read from
the original Bus. All nonstack reads/writes retain their real instruction PCs.

The explicit execution profile is serialized single PE. Counter observations
are inherited unchanged from this target's own initial architecture. Missing
RAM, counter, architecture action or unimplemented branch stops at its actual
PC; no value is supplied by this API. The reused scheduler return keeps its
existing strict idle/unmasked/trace-producing boundaries.

## Saved new result

The only C execution of this new target passed:
`../../ane-mmu-runtime-environment-return/C/checks.json`.

The original 1,031-word scope is `9B768 → 7CAC`. C matches 116 ordered
nonstack reads, 75 ordered nonstack writes, 11 escaped saved-pair reads,
6,348,464 bytes of complete nonstack RAM, the complete architecture and
finite counter state, unchanged Device transactions, and its final register
ABI. The scheduler-return prefix also matches every ordered data access,
including its stack accesses. The result is Task `200068F948`, PrintLock
`200069B2D8`, `W0=20001`, `SP=EA8E0`, and two actual allocator computations.

The saved `C-target.json.gz` precedes comparison. `input.json.gz` records the
initial state and ABI. `--cached-reference` compares that retained C output
without executing C again. Guest, Unicorn, prior-C and old-ABI runs in this
checker are all zero; the main runner separately checked the original words.

Command from repository root, using the existing WSL venv:

```sh
python -B research/ane_ap_notify/mmu_runtime_environment_return_check.py
```
