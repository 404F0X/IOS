# Continuous host descriptor consumer → IPC mapping → channel caller

`runtime_channel_connected_reference` directly composes the existing host and
IPC implementations on one `mapper_bus`. It starts at actual7478 or7508,
consumes the supplied host descriptor through its original cached mapper,
publishes output fields, performs the bounded copy and optional zeroing, then
executes the real2C920 resource/lock/VM-request path. If that returns, its actual
value is passed to the original7984 caller and descriptor/channel constructors.

The original `runtime_channel_host_reference` keeps its layout and original
strict tail. `runtime_channel_host_with_tail_reference` adds an explicit optional
tail interface at the actual7978/7980 call ABI, before any2C920 read. This interface
is implemented by the new component; it does not supply a mapped address.
`channel_connected_result` retains distinct host, mapping and caller results and
pending calls, including formatter and object constructor. The real32C7C and
6BE0 calls route directly into runtime_channel_objects_reference; its effects
are included once in the totals. The final host status and effect counters include the connected
tail. No RAM, CPU state, mapping return or allocation output is copied from an
independent test or from the retained native reset Bus.

## Two implementation defects fixed by continuous original execution

- Actual7574 is `CSEL X9,X27,X10,HI`: the map length is the **larger** of incoming
  stub and header+50 lengths. The old host implementation selected the smaller.
  Earlier host checks ended at the pool call before this value was consumed.
  The connected enabled-VM case exposed the actual10440 versus incorrect800.
- Actual2CB60 reads the8-byte file literal atB0348 before immediate mapping and
  2CB78 writes it to the private attribute slot. The IPC C had skipped that read
  and omitted the fourth argument of3B2C4. The repaired path stops on the missing
  literal, or supplies X3 pointing at its actual private SP+20 slot. For entry
  2C920 the private SP is the input SP minus70;34A70 already has that private SP.

The first three C outputs containing these defects remain in the output directory
as excluded diagnostics. Corrected results are separately saved as
`*-C-corrected.json.gz`; original raw targets are reused. The only initial harness
comparison error counted access kinds as `read/write` instead of their recorded
`r/w`; correcting that comparison did not rerun C.

## Saved new evidence

`Q/ane-channel-connected/checks.json` records five new continuous ABIs:

| Input | Actual endpoint | Retired original instructions |
| --- | --- | ---: |
| Host, cached mapping, clear65, no pool backing |34664: missing pool field |397 |
| Same host with explicit pool/registry/deferred fixture and VM enabled |2E08C actual tail call |609 |
| Immediate mapping, no constant backing |2CB60: missing B0348/8B |641 |
| Immediate mapping with exact primary literal |3B2C4 actual map call, including X3 |650 |
| Host through descriptors, formatter and registry/heap constructor |11898: missing508760 pool global |4150 |

All6447 raw instructions and independent C effects match: complete declared
nonstack RAM, ordered accesses, Device transactions, architecture/DAIF and exact
pending arguments or fault. The original targets precede C execution. Already
passed old ABIs are not rerun; expanding to the fourth case reused the first
three raw/C outputs. The fifth case executes the original host/IPC/formatter/object code continuously.
Its explicit software parent inline name, empty registry and null optional
registry hooks are recorded in the input; it computes the actual node/registry
allocations and96B zeroing before the pool dependency. It supplies no resource
pool global or completed channel objects. The8-group6CD8 loop and final caller
publication remain incomplete for the eight-group path.

## Ordered producer connection

`runtime_channel_initialized_reference` now executes the real ResourcePool,
registry-hook installation, SemaphorePool and SignalPool producers before this
consumer on the same Bus. The new consumer routes the installed1E190/1E1C8
registry hooks into their actual implementations and passes their current DAIF
through the original call ABI. Nested effects are included once. Actual71EC/
71F4 release calls route to93B4C classification and boundary-tag coalescing.
The connected result appends hook/release diagnostics without changing its
existing field offsets. See `mmu_runtime_channel_initialized_check.md` for the new
combined raw/C evidence and its explicit software-function boundaries.

The post-constructor descriptor-table publication loop and final GPIO stores
are implemented from their original words; the eight-group execution still
depends on the derived constructors completing. These bodies are not counted
as executed merely because their C control flow exists. The separate new
count-zero host ABI executes both releases and final GPIO publication through
the real caller return; see `mmu_runtime_channel_empty.md`.

These are explicitly supplied software interior-function ABIs. The host header,
finite GPIO inputs, pool/registry/heap and incoming private caller arguments are
identified as such in every input. Exact vtable/string/literal bytes come from
the bound primary ANE payload. The original native reset still lacks its GPIO7
response at88F4, and the AP lifecycle still lacks its true VM/IOVM resources.

```text
python -B research/ane_ap_notify/mmu_runtime_channel_connected_check.py \
  --include-map-call --include-objects \
  --object-source ../../ane-channel-ipc-objects/source.json
```
