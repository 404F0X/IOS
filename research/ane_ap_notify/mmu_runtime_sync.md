# 9A97C synchronization signal

The T8132 ANE `9A97C` routine is a signal/post operation. Its original
mailbox caller executes `98230 ADD X0,X19,#a0; 98234 BL9A97C`; the current
receiver is `DA420` inside mailbox object `DA380`. Original `98404` initialized
that field before this call.

## Implemented function and interface

`runtime_sync_reference(bus, object, return_pc, daif, execution_profile,
result)` uses the existing `mapper_bus` read/write callbacks. Explicit
`RUNTIME_SYNC_SERIALIZED_SINGLE_PE` selects a serialized software function
ABI; no other writer can interleave the atomic operation. This is the same
single-PE contract used by the shared original-word CAS hook.

`9A994/998` supply expected `0` and desired `1`. The actual plain 64-bit
`CAS X8,X9,[X0]` at `9A99C` reads the word, conditionally stores `1`, and
returns the observed word. It is not replaced with a successful-call service.

| Observed word | Actual behavior |
| --- | --- |
| `0` | Store `1`; return `W0=20001` |
| `1..3` | Leave word unchanged; return `W0=20001` |
| unsigned `>=4` | Reach `9A9BC BL9AAAC`, the scheduler-lock/waiter path; strict C boundary |

The `20001` function result also occurs after the successful `0→1` store; it
is distinct from the C API status `0` meaning the function returned. A missing
read/write reports status `1/2`, `stop=9A99C`, address and width `8`.
Unsupported profile/alignment or the contended path returns status `4`.

The fast path has no DAIF, barrier, guard, or PAuth instruction. `A57B0` saves
callee GPRs on this call's stack and `A5368` restores them and returns; those
helpers are not PAC operations. DAIF is preserved. The original-word checker
covers live stack/GPR behavior, while C covers the actual non-stack access and
state transition.

Complete fast-path binding windows are `[9A97C,9A9BC)`, `[9AA04,9AA10)`,
`[A57B0,A57C4)`, `[A5368,A5380)`. Contended `9AAAC` leads to the existing
`968A4` scheduler spinlock/IRQ path and subsequently waiter wakeup; this module
retains that boundary instead of manufacturing a scheduler result.

## Results

`Q/ane-mmu-runtime-sync/checks.json` reports **8 new function ABIs / 184
original instructions PASS**: all four fast states, two pointer-bearing slow
states and missing CAS read/write. Original targets were saved before C
comparison. The original engine reuses the precise CAS implementation from
`resource_pool.oracle`, executes the ordinary prologue/epilogue words, and
checks callee-saved GPRs/SP on return. Existing guest prefixes executed: `0`.

`same-reset-checks.json` consumes the main worker's saved
`actual-finite-device-caller-18-code-9a97c.json.gz`. This exact Bus executes
`DA420:0→1` and reaches the observed return fetch at `98238`; C predicts the
same ordered non-stack reads/writes and complete non-stack RAM over the
6,414,000-byte backing. This cached comparison executes guest/Unicorn `0`
times. Its RAM expectation applies only this function's original non-stack
write delta to its captured initial memory; stack/CPU are the main original
oracle's scope.

The original native Device-read boundary and the main worker's independent
finite Device observations remain part of the parent lifecycle. This module
introduces no new Device/clock values or allocation results.
