# Same-Bus start failure completion and physical resource publication

`Q/ane-driver-start-resources/independent-checks.json` is PASS for **15,578 new
original instructions, 289 phases and 3,913 unique original words**. The
accepted 3,309-instruction parent and all earlier guest inputs were restored;
their instructions were not replayed. `boundary-checks.json` checks the added
dictionary PAC and exact final native mapping boundary against saved fixtures.

The original H11 start now returns **false, X0=0**, at its real RETAB
`8eb42f8`, preserving the already observed NULL resource lookup. The same
driver `490000` and provider `4b0000` then receive all six physical resources
from the archived target DT through real descriptor factories, OSArray methods
and registry publication. A separate complete start call on a new stack gets
resource 0 successfully and reaches the real mapping method. It stops at
`865e3b8`, reading the absent **kernel_task global `7ad2790`**. No mapped VA
has been returned, and the caller's `STR X0,[driver+298]` at `8eb37fc` is still
pending. All PC/global offsets here are relative to `fffffe0000000000`.

## Original failed start

The missing class at `a169024` is specifically
**IOSurfaceSharedEventListener**, metadata `adf6390`, size `38`, object vtable
`7ea1900`, metadata vtable `7ea1990`. The complete original static constructor
`a16ba84..a16bbc4` constructs five real declarations at `adf6390/3b8/3e0/408/430`.
The second class has the listener as its direct superclass; the remaining
four superclass arguments point to OSObject metadata `aba40e8`. Existing
OSObject accounting is retained and incremented by the real instance counter
method; the root metadata's native registration lifecycle remains inherited
from the explicitly bounded parent component.

The original factory calls its actual allocator `a168edc`, OSObject constructor,
PACDA vptr publisher, `instanceConstructed`, and complete listener init
`a16909c`. Actual `IOLockAlloc` initializes the 16-byte mutex and increments its
existing group count. Actual `thread_call_allocate_with_priority` initializes
the fresh 128-byte object with signed callback `a169120`, owner=listener,
priority=1, flags=`201`, references=1. The real H11 tail publishes the listener
to `driver+3b08` and returns false to the original caller at SP `753e00`.

Native allocator Frames are retained as
`native-listener-mutex-zone-missing.json.gz` and
`native-listener-thread-call-zone-missing.json.gz`. Exact-size fresh allocation
return ABIs supply storage, while original instructions produce object fields.
The new listener compiler declaration is parsed by the existing target
`872ee28` method and compared with the existing independent typed-view C model.

## All archived ANE resources, through actual producers

The existing `avd/device_memory_producer.dt_resources` parser is reused with
only its node selector parameterized from `/arm-io/avd` to `/arm-io/ane`,
including nested code constants. Its ranges arithmetic and complete reg loop
are unchanged. `archived-ANE-resources.json` records the original payload,
node properties and containing arm-io range for each resource.

| Index | DT bus address | Physical address | Length |
| --- | --- | --- | --- |
| 0 | `300000000` | `500000000` | `2000000` |
| 1 | `180700000` | `380700000` | `18000` |
| 2 | `180724000` | `380724000` | `4000` |
| 3 | `1803c0000` | `3803c0000` | `30000` |
| 4 | `11000000` | `211000000` | `ff4000` |
| 5 | `1882c8000` | `3882c8000` | `4000` |

The complete actual static constructor `86666d0..8666840` produces
IOMemoryDescriptor-family metadata, including the direct parent at `aba2b80`
and IOGeneralMemoryDescriptor at `aba2bd0`. It consumes the already explicit
kIOTracking policy. Fresh null zone declarations select the real fallback
allocator; native zones are not fabricated. Growth of the real pending-class
vector reaches native zone introspection, saved in
`native-class-load-old-buffer-zone-introspection-missing.json.gz`; the inherited
finite retired-buffer free contract retains those retired bytes.

For each resource the **complete original factory `866708c`** receives
`(physical_address,length,800,NULL)`, writes its own IOAddressRange on its stack,
dispatches through the target metadata allocator and calls the complete
physical initializer `8664120` with options `820`. The target copies each range
inline, sets length/pages/highest-page/wire state and returns a real descriptor.
Each `physical-descriptor-N.json.gz` preserves the complete new 176-byte object.

The already constructed real OSArray class executes `withCapacity(6)` at
`8583200` and six complete `setObject` calls at `8581bb0`. The actual 48-byte
storage holds all descriptor pointers. The real provider
`IORegistryEntry::setProperty(OSSymbol*,OSObject*)` at `85fb120` publishes the
array under the already produced IODeviceMemory symbol. Its native registry
locks run using the same Bus's published CPU/thread context. No descriptor,
registry, metadata, PAC token or object RAM is imported from the AVD fixtures.

`provider-IODeviceMemory-published.json.gz` preserves the publication before
starting again. The full real `getDeviceMemoryWithIndex(0)` returns descriptor
`182e000`; array=`1834000`, signed storage authenticates to `1835000`.
Existing AVD `device_memory_init.c` is linked unchanged for independent complete
physical initializer comparisons; its fixed AVD object addresses are not used.

## New start and restore

`before-new-full-start.json.gz` records a distinct full method ABI:
`PC=8eb30a4, X0=490000, X1=4b0000, SP=1a0ef00` after changed provider input.
The original failed start remains separately archived and returned false.
This new call executes the actual initializer and full SoC config again with
its new inputs. Existing pure constructor, collection, local interning,
BootArgs and method services are reused; no old execution prefix is replayed.
The target then calls provider `mapDeviceMemoryWithIndex(0,0)` at `8eb37f8`,
dispatches into descriptor `map`, and stops before reading `kernel_task`.

Restore without replay:

```python
saved, state, frame, code = driver_start_resources.restore(
    Q / "ane-driver-start-resources/current.json.gz")
```

This returns the same Bus bytes, persistent written-byte provenance, exact
Frame, unified PAC profile and all bound original words. `saved['workflow']`
contains physical resources, produced descriptor/array pointers and the
successful getter return; `saved['arch']` retains the actual component's TPIDR
publication. `native-map-kernel-task-missing.json.gz` is an exact alias of the
final strict checkpoint. It requires actual kernel task/VM context next;
full PE also still requires BootArgs+60. Archived PA resources and sparse
BootArgs component containers supply no guessed VM or device-live addresses.

## Commands and independent checks

Use the existing WSL researcher venv, from the IOS root:

```text
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_start_resources.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q <Q> --output <Q>/ane-driver-start-resources
# Subsequent commands resume the exact newly stopped Frame; no parent replay.
# Add --resume for continuation after binding a new local input/service.
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_start_resources_check.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --output <Q>/ane-driver-start-resources
```

Saved per-continuation logs document the actual initial and resume commands.
The checker reads saved new phases, compares every executed word with the
21G93 KC, and compiles the independent C with `-Wall -Wextra -Werror`. It
compares five complete metadata declarations/expansions, listener 56 bytes,
mutex 16 bytes, thread-call 128 bytes, the full original failed-start driver
`e380` bytes, every full physical descriptor before/after array tagged retain,
the full array/storage, actual registry publication and checkpoint restoration.
The public source-shaped reference is XNU10063.141.1; original target words,
not an assumed public source version match, define target behavior.
