# Channel IPC resource, deferred mapping and descriptor component

`runtime_channel_ipc_reference` exposes independent entry/31-register/SP/
caller-return/DAIF/serialized-profile inputs. The stable `mapper_bus` owns
all memory and architecture effects. The ordinary service-table invoke ABI
retains unresolved calls and their defined arguments/return PC.

Supported entries:

| Entry | Actual implementation scope |
| --- | --- |
| 34A70, LR2C968 | Continue the retained finite host boundary using live X20 mapper, X21 physical address, X22 length; acquire the real resource then continue2C968 |
| 2C920 | Acquire/reuse mapper+48 mutex, recursively lock, dispatch underlying VM request, query actual current record and release/decrement recursion, return actual deferred address |
| 5700 | Align supplied physical/virtual addresses to64 and construct all eight256-byte channel descriptor records with original bounded names and fields |
| 7984 | Continue the actual caller through progress GPIO6=7,5700,GPIO6=8 and6CD8 |
| 6CD8 | Real8-channel table/scratch/visited allocations, flag initialization and first type-group construction through its actual32C7C call |

No shared handshake file is modified. Required link units are channel_ipc,
environment_pools, object_registry, sync, timer and gpio_io. The IPC module
privately reuses environment_hooks.c's mutex, current-record query and
IRQ/accounting algorithms; a separate environment_hooks.c link is unnecessary.

## Resource and VM request path

34A70 calls3464C with private output storage, using the existing real pool C.
The consumer performs queue head CAS, reads the eight-byte payload, clears
its occupancy byte, signals queue+28 and updates pool high-water usage.
The returned resource is then written to mapper+48 at2C96C.9BAA8 uses actual
D9E28 owner and original CAS; recursive acquisition increments mutex+10 at
2C990. No pool or lock pointer is returned by a software service.

The same target's mapper+58 object selects primary vtable D4DA0+18=2F0B0.
That function's +5C=0 branch writes its real88-byte command ring record:
command0, masked36-bit address, original physical address, length, line1AE,
flagsFFFFFFFFFFFFFFFF and the two status bytes. It updates producer index,
per-command and total counts, and executes its original MOV W0,0 return.
This is a deferred command log, not an observed hardware mapping.

When mapper+40=0,2C920 proceeds directly to current-owner lookup and unlock,
returning the original36-bit address. With immediate mapping enabled, it
consumes globals508708/508700, computes alignment/length and retains the real
3B2C4 call. Enabled address-space+5C dispatch retains the actual2E08C boundary.
Neither path supplies page-table allocation or mapping success.

## Descriptor and channel setup

5700 builds every descriptor's bounded64-byte name and +40/+44/+48/+50 fields.
The eight data offsets from the aligned physical base are800,C800,CC00,CE00,
DE00,EE00,F000,10000. Counts are300,10,8,40,40,8,40,10 (hex). Names come from
exact primary payload strings.5524's scalar copy and SIMD/8-byte/byte zero
padding preserve their original access PCs and grouping.

The caller then invokes6CD8 with its actual private incoming count and mode.
For the real8-channel layout, four allocations are computed by the reused
method-heap boundary-tag allocator: table192B, scratch256B, visited8B, and
first object168B.6CD8 publishes table/count at4B81A0/4B81A8, clears visited,
groups matching descriptor types, fills the first scratch row and reaches
32C7C. This formatting/class-construction dependency remains strict; later
6BE0 construction, channel-table completion/free and final caller publication
are not claimed complete. Other channel-count branches retain6D50 as their
current implementation boundary.

## New evidence

`../../ane-mmu-runtime-channel-ipc/checks.json`:

- Unmodified retained finite Bus34A70:12 new original instructions stop exactly
  at34664 reading undeclared pool630050; no new backing was supplied.
- Explicit new software pool/deferred-VM/registry/heap fixture:388 retained
  original instructions return7984 with value10020000, real resource633000,
  ring record651000 and proper owner release.
- Actual7984 continuation of that software fixture:1995 retained original
  instructions build all eight descriptors, perform four real allocations
  and stop at32C7C with its actual arguments and return6F5C.
- Existing recursive mutex variant:251 original instructions preserve owner
  and the original recursion count after increment/decrement.

All four C inputs execute once. Complete declared nonstack RAM (20,629B in
the explicit fixture), ordered accesses, finite Device transactions, strict
accesses, DAIF/actions and return/pending-call ABI match. Three omitted pure
code tails were bound at99EE8,9C334,A54A4; raw original execution resumed from
the saved stop without replay, while C results remained cached. One early
caller preparation derived before parent return is retained but excluded.
The four adopted saved targets total2646 retired original instructions.

The new fixture explicitly defines pool/ring/mutex/registry, a deferred VM
record ring and a valid single-free-block method heap; both raw original and
C compute returned resources/addresses/allocations. It also supplies the
caller's three private interior locals. No same-reset pool or AP-writer RAM
is imported. Main native execution remains at88F4 awaiting its GPIO7 input;
this component provides no ready magic or hardware observations to that Bus.
# Object continuation addition

`mmu_runtime_channel_objects.md` records the new independent32C7C/6BE0
continuations and their saved1913-word comparison. The IPC result ABI is
unchanged. After a supplied real formatter invoke returns, `ip_channels`
now emits the original6F7C constructor invoke with its actual allocation,
name, parent, mode/flag, type, scratch pointer and group count. The next
unimplemented post-constructor boundary is6F80.
