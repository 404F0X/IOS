# Channel-name and object-construction continuation

Target: the same h16 ANE firmware image as the IPC component. Input is the
saved independent software Bus's actual `32C7C` Frame from
`ane-mmu-runtime-channel-ipc/software-returned-caller-descriptors-channels-target-complete.json.gz`.
The reset/main execution remains at `88F4` awaiting its first GPIO7 read.

`runtime_channel_objects_reference` preserves `channel_ipc_result` layout and
accepts `32C7C`, `6BE0`/`6AAC`, and the real live-stack `6F5C` continuation.
`32C7C` supplies `%s%s%02d` to `9FE44`/`9F87C`. The C state machine parses the
format bytes and original dispatch table, consumes the parent inline name,
`ChMan`, and signed integer, and executes the bounded `9FEBC` output callback.
It computes output bytes; no formatted output or helper return is supplied.
The supported conversion states are `%s`, signed `%d`, numeric width and zero
padding. Other formatter states stop at their original dispatch address.
The variadic list/conversion buffer are C locals; destination storage belongs
to the supplied Bus. Private-stack instruction effects are outside this
function ABI's comparison; nonstack accesses retain original PCs and order.

`6BE0` branches to `6AAC` and calls `11840`. This continuation executes the
existing named-base/registry and boundary-tag heap algorithms against its own
Bus, writes the actual vtable/fields, and implements `93BEC` multiplication,
real allocation, zero-fill through shared `runtime_memory_fill`, and lock
release. It then reads the real resource pool global `508760` and can call the
existing pool dequeue C. The subsequent `3751C` helper is restored below.
Zero-channel/assertion and unsupported fallback paths stop
at their original code boundary; they receive no success result.

`mmu_runtime_channel_ipc.c` now preserves its computed A8 allocation and,
after a real formatter invoke returns, issues the original `6F7C ->6BE0`
constructor call with all eight actual arguments. The old no-invoke `32C7C`
boundary remains available. Immediate mapping also reads original `B0348`
attributes at `2CB60`, stores them at the real private stack slot, and passes
that pointer as X3 to `3B2C4` (mask F).

New evidence: `../../ane-channel-ipc-objects/checks.json`, four saved raw-word
targets followed by four first C executions, **1913 newly retired words**:

| New input | Original stop | Result |
| --- | --- | --- |
| Saved parent name untouched | `9FCC0`, read `620080` | PASS, 321 words |
| Explicit software parent name `ANE\0` | return `6F5C` | PASS, 605 words |
| Literal formatted-name return, registry untouched | `BC64`, read `50858C` | PASS, 240 words |
| Explicit software registry/node/hooks | `11898`, read `508760` | PASS, 747 words |

The final input uses an explicit new 0x30-byte parent registry, its head/count
zero, guard `50858C=1`, null optional hooks/global callback and the original
`D4E90` setter slot. The C computes three allocations (registry, list node,
96-byte zeroed channel-row allocation). Its 173 ordered nonstack beats and
all 20836 declared nonstack bytes match the retained original execution.
All cases compare complete declared nonstack RAM, ordered reads/writes,
strict access, Device plan/receipts, DAIF and architecture actions. No Device
input was added. Complete CPU/private-stack equivalence is outside this C
function ABI. The newly saved raw targets preserve their complete CPU/SIMD
Frames.

Pure-code tails initially absent from the new raw harness were continued
from their saved original Frames: `A01FC`, `32F4C`, `2CF68`, and `93544`.
The initial targets and continuation targets remain separate; merged targets
are comparison views. No earlier raw instructions or old IPC cases were
executed again. The linker-only first build failure is retained in console
history; no C input had executed before the private heap-export name was
made distinct. The checker now caches each C output before comparing.

Link additions: `mmu_runtime_channel_objects.c`, `mmu_runtime_memory.c`.
The ordinary `mmu_runtime_object_registry.c` remains linked for the existing
pool library. The objects translation unit reuses that source with private
export names and imports no other execution's RAM.

The original four cases remain cached at the missing `508760` boundary.

## Same-Bus ordered-pool lifecycle continuation

The next input starts at the actual saved `11898` after the separate ordered
Resource/Semaphore/Signal pool producers. `11898` continues the live `11840`
frame, including three real SemaphorePool dequeues. `3751C..37578` reserves
one SignalPool capacity: `+48` available is decremented, `+50` issued is
incremented, and `+58` peak becomes `max(peak, capacity - next_available)`.
Its boolean result is computed from the original available count. The real
`94660`/`946C4` IRQ and active-accounting algorithms are reused with private
exports; counters and callback dependencies remain reads of this Bus.

`118E4` clears the object's `+98`; the third Semaphore is published at `+88`.
The base then returns to `6AE0`. The continuation reads the caller's actual
saved priority at `SP+10`, writes the derived `D40E8` vptr and tag at `+A0`,
and installs callback `6B78`/context through `11BA4`. Each original 32-byte
channel declaration feeds `11BAC`, whose computed 96-byte row contains the
bounded 32-byte name, count at `+20`, mode at `+28`, zero byte at `+2C`, and
the result of the true `3C058` buffer factory at `+30`.

The factory reads its real allocator callback at `50BE48`. The known
`93BEC` allocator uses the same boundary-tag heap and actual zero-fill;
unknown callback targets retain their exact invoke. It writes the callback,
context, flags/count, buffer, and queue state. When flags bit0 is set, it
initializes each 64-byte buffer header and calls the actual nonzero flush
callback at `50BE60`; its value receives no default.

`11D3C` publishes the tag, obtains the fourth Semaphore, reads TaskPool
`5087A0`, and retains the real `38268`/`9AB1C` calls as unresolved pending
ABIs when no executable callee is supplied. The implemented `9A97C` signal
fast path is called directly. `12408` reads the live controller/vtable and
dispatches its slot30 method. No allocator or scheduler success is supplied.

New code-only windows are `3751C..37578`, `11BA4..11F2C`, `3C058..3C130`,
`5524..5674`, and `12408..12430`. Their half-open ends exclude subsequent
functions. The new checker is `mmu_runtime_channel_object_lifecycle_check.py`;
it accepts only a real first-`11898` parent checkpoint, saves the input and
new original target before executing C, and compares all declared nonstack
RAM, ordered access, strict failures, Device receipts and IRQ actions.
The private query/scratch spills remain C locals; the required escaped
priority save is read at its actual PC. Full GPR/private-stack state is
retained in the original execution rather than promised by the C ABI.

The first new lifecycle input is the preserved `11898` waypoint in
`../../ane-channel-initialized/actual-host-to-11898.json.gz`, reached after
the real ordered all-pools producer. Evidence is
`../../ane-channel-object-lifecycle/checks.json`: **533 new original words**,
92 ordered nonstack beats and all 21260 declared nonstack bytes match C,
including strict read, Device receipts, DAIF and IRQ actions. The input,
original target and C output are saved separately before comparisons.
There are zero new pool fixtures, allocator returns or callee successes.

The actual base constructor returned to `6AE0`. Object `664020` has the
derived vptr `D40E8`, rows `663F60`, Semaphore resources `664760`, `664740`
and `664720`, callback `6B78`, and its own context pointer. SignalPool
`664318` changed available32 to31, issued0 to1, and peak0 to1. Exact values
and their saved-memory origin are in `produced-fields.json`.

The derived constructor is now strictly paused at `11BE8`, missing the
8-byte minimum-buffer-alignment global `508710`, before the first row's
alignment test. Its real writer is `2B874`; the distinct page-byte global is
`508700` (`2B880`), and page mask is `508708` (`2B8A0`).
`target.json.gz` preserves the complete actual CPU/SIMD/stack state;
`continuation-input.json.gz` exposes that exact next input with constructor
return boundary `6F80`. No alignment value was added. The later string,
buffer-factory and Task methods are implemented but remain unexecuted by
this lifecycle input. Earlier four object cases and their 1913 words were
not rerun.
