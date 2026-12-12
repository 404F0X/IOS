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
existing pool dequeue C. The subsequent `3751C` helper remains an explicit
invoke boundary. Zero-channel/assertion and unsupported fallback paths stop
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

Remaining: supply a separately declared software resource pool to the new
ABI, restore the subsequent real signal/channel construction helpers,
finish the eight-group `6CD8` publication/free loop, then execute caller
`79E8..7A50` through final GPIO publication and return. This batch stops at
the actual missing `508760` pool input.
