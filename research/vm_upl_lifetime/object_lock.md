# vm_object exclusive lock, 21G93

`upl_object_lock_reference` restores wrapper `fffffe00080E9F58..80E9FE4`
and `lck_rw_lock_exclusive` at `fffffe000802DC10..802DCBC`. Entry selects
whether its third argument is a VM object or an rwlock. Return PC, serialized
atomic profile and strict invocation bridge are explicit. Link `object_lock.c`;
the shared mapper Bus and service-table ABI come from `error_completion.h`.

The wrapper reads `kernel_object@fffffe000AB5D048`. Ordinary objects tail-call
the exclusive lock with `object+8`, after restoring the wrapper's private
frame. The kernel-object branch executes the two real counter increments at
`AB5D008` and `AB51DC8`, then reads `AB2C428`, and stops at unsupported
`PACIZA X16@80E9FAC` with raw word `DAC123F0`. Trace/PAC success is not supplied.

The exclusive lock executes ordered Bus operations at their original PCs:

1. `802DC28 MRS X20,TPIDR_EL1` is action8 with raw word `D538D094`.
2. `802DC30 LDRH(lock+A)` tests the sleepable flag. Non-sleepable locks require
   `thread+1A8 != 0`; otherwise the original panic call `872D078` is pending.
   Sleepable locks increment the 32-bit `thread+204` counter before acquisition.
3. `802DC68 LDXR(lock+8)` rejects contended bits under mask `DFFFF`. That path
   preserves the actual pending call `802D608(lock,0)` and return `802DCA0`.
4. The uncontended path executes the separate `802DC80 CASA` read and write,
   setting state bit `80000`. A successful compare then reads `thread+4A0`
   and writes the 32-bit owner identifier at `lock+C`.

Profile1 is a serialized single-PE component ABI. CASA reads and commits are
ordered Bus transactions, with the Unicorn MAX oracle's failed-compare
old-value write convention. Profile0 stops at the actual CASA instruction.
The pre-existing `ane_start_context_rwlock` comparison-buffer algorithm
provided mask/offset concepts; this component restores the actual ordered
accesses, strict architecture interface, wrapper and pending callees. Private
stack spills and return PAC are opaque function-ABI mechanics in C; original
targets retain all GPR/SIMD/SP/NZCV, stack writes and complete blocks.

## New execution results

Evidence directory: `../../upl-object-lock/`.

`C/checks.json` passes six new, separate function ABIs, totaling 194 retired
original words. Original targets were saved before C; every C case passed its
first execution. Comparisons cover complete nonprivate RAM, ordered reads and
writes, architecture requests, strict PC/address/width, pending target/defined
arguments/return, and real return X0.

* Unknown TPIDR stops at `802DC28/D538D094`.
* Explicit software sleepable lock: state `400000 -> 480000`, thread count
  `7 -> 8`, owner `A1B2C3D4` is stored, and the wrapper returns.
* Explicit software non-sleepable lock with preemption count3: state
  `0 -> 80000`, owner is stored, sleepable counter stays7, and it returns.
* Contended sleepable state `400001`: thread count increments before the
  strict `802D608` call. No successful slow-lock result is supplied.
* Non-sleepable preemption count0 reaches the original panic call.
* Kernel-object branch commits its two actual increments before strict PACIZA.

The software TPIDR, thread fields, comparison global and lock words are
declared component inputs in `inputs.json.gz`. They are separate from the
current native CPU and from any constructed kernel lock inventory.

## Actual new context continuation

`linked-inputs.json.gz` inherits the saved
`upl-abort-context/ordinary-context-thread-to-object-lock-target.json.gz`:
the exact callee Frame, all produced blocks, declared software architecture,
and incoming return `fffffe00080FFFA8`. Its earlier 53 words are reused as
saved state; they are not executed again. No bytes or CPU values are added.

The new six-word wrapper prefix stops at `fffffe00080E9F70`, missing the
8-byte `kernel_object@fffffe000AB5D048`. Its complete raw Frame/blocks and
strict fault are in
`actual-context-callee-missing-kernel-object-target.json.gz`.
`C-linked/checks.json` passes the same Bus boundary on the first C run.

Thus this batch has seven new cases and 200 new retired original words. The
actual context chain needs the real kernel-object classification inventory
next. The standalone unknown-TPIDR result and slow/panic/PAC boundaries remain
preserved. The root context composition can invoke this API directly; its
`pending`/status result propagates a real missing dependency.

`object_lock_check.py --targets-only` saves new originals, the default compares
the six independent inputs, and `--linked-only` consumes the actual saved
context callee. Existing raw targets and C results are cached separately.
