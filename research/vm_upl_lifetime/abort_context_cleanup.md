# Actual UPL context writer through cleanup and return

The connected implementation starts at target `80FFE00`, the interior ABI immediately after the context-allocation result. It composes the actual context writer, exclusive object lock, page setup, existing abort/collapse tail, object unlock, and UPL mutex/context cleanup on one Bus. Neither allocation nor a successful VM service is supplied by the composition.

The context producer executes the real TPIDR read, UPL mutex CASA and saved-thread/work writes. This closes the previous `81005B8` missing-saved-thread dependency for the explicit software case. The lock component executes `80E9F58` and `802DC10`, including the actual thread rwlock count. Page setup then reaches the device-UPL no-page tail, activity decrement, NULL-shadow collapse, rwlock release, UPL mutex release, and original RETAB.

Five connected cases passed independent C against preserved target executions, comparing complete nonprivate RAM, ordered accesses, architecture actions and the return ABI. They add **323 retired original instructions**, with **zero old parent instructions replayed**:

| Input | Actual result |
|---|---|
| NULL context, range error | Returns 5 to saved caller |
| NULL context, zero-sized vector | Returns 0 to saved caller |
| Empty vector records | Returns 5 to saved caller |
| Allocated context, range error | Reaches actual `808D6A0` context-free dependency |
| Explicit software device-UPL postallocator ABI | Returns 0 to saved caller after genuine lock/setup/collapse/cleanup |

The last input supplies an unheld sleepable object lock, one object activity reference, an empty shadow and a thread as explicit initial function arguments/storage. The real algorithms move thread rwlock count 0→1→0, acquire/release the UPL mutex, consume activity 1→0, and publish empty=1. The context allocation result is explicit NULL. The native allocator, page inventory, BootArgs and full entry remain unresolved.

The generic original-word harness classified the real saved kernel caller as an unknown callee after RETAB because its generic synthetic return sentinel differs from this saved prologue. Four return receipts establish that `81005A8` actually retired, PC equals the initial saved LR at SP+C8, and SP restored to initial SP+D0. Raw records remain unchanged; comparison normalizes that proven function-return boundary. No original execution or successful callee result was added for this adjustment.

Inputs, raw targets, first C outputs, four return receipts and `checks.json` are in `../../upl-abort-context/cleanup/`. The new context, object-lock and page-setup component checks remain in their respective parent output directories. The shared harness adds only an opt-in opaque AUTIBSP return convention paired with its existing opaque PACIBSP convention; native PAC keys are not provided by this software ABI.

```
python -B research/vm_upl_lifetime/abort_context_cleanup_check.py
```

Existing target and C records are reused by the checker; it creates only missing records.
