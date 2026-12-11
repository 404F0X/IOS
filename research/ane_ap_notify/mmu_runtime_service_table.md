# A3988 startup / A3AFC 72-byte service table

Static preparation for the actual reset continuation. `A3988(0)` performs
command20 through the live `D8890` object, enters the real `50AC29` protected
region, grows the separate table at `DA220` with capacity `DA218`, and calls
the `9B200` worker factory with name `CDA94`, entry `A3D18`, argument `DA1D8`,
stack size `800` and priority `3E`. This precedes the `7C14` current-stack
System Thread/adopt caller.

`runtime_service_table_reference` supports actual entries `A3988` and
`A3AFC`. It uses current-Bus read/write/action callbacks. `A3AFC` executes
the original realloc, complete zeroing, and each new72-byte record's
`+0=1/+4=1/+10=00000000FFFFFFFF/+38=index` writes. `MOV W11,#-1`
zero-extends before the64-bit store. The existing callback-vector source
supplies its allocator/realloc/memcpy/memset implementation; its16-byte
capacity algorithm is not used. Link this TU plus `mmu_runtime_timer.c`,
`mmu_runtime_device_dispatch.c` and `mmu_runtime_device.c`. The actual
`99D70` virtual call runs that existing complete dispatcher, including its
command20 fresh Device read and bit0 RMW; this caller supplies `X2=X3=0`.

DAIF is an explicit bank input. The `9C2DC/9C310` region entry/exit runs the
actual IRQ accounting and `50AC29/2A` state transitions. Timer reads use the
existing timer C and `MAPPER_MRS` on the exact raw instruction. A new counter
read requires a separately admitted observation; no prior sample is reused.

External virtual methods, `9B200`, `9C150`, `9BC20` and a pending scheduler
request have exact `service_table_call` arguments and return PCs. An absent
invoke returns a strict pending frame; this preparation does not supply
their return values. The checker's `--factory` bridge links the actual
`runtime_thread_factory_reference` from `mmu_runtime_thread.c` for9B200.
It passes only the six defined arguments and the same Bus's explicit
CurrentEL/SPSel/DAIF; it imports no constructor object or running context.

The original missing literal at `9684/D8890` remains a strict read. A later
cold-file admission is an explicit new input, not bytes extracted from a
target's final RAM.

## Cached same-reset results

`Q/ane-mmu-runtime-service-table/checks.json`: stages36..38, `A3988` to the
actual pending9B200, complete6348472B nonstack RAM and41 normalized ordered
writes match. Original command20 consumes the separately admitted fresh
`2468ACE1` and computes `2468ACE0`. Real realloc72 yields `D8B78`, capacity1
and the complete72-byte record. `50AC29` remains1 at the genuine factory call.

`Q/ane-mmu-runtime-service-table/factory-chain/checks.json`: stages36..39
link the genuine factory C, return `D8AC0`, then execute the real caller's
`A39F4` publication `50AB00=D8AC0`. All739 normalized ordered nonstack
writes/6348472B RAM match; strict next call is `9C150(D8AC0,3F)`. DAIF,
architecture input plans, translation domain and Device position63 match.

The outer protected-region C executes its own two DAIFSet action callbacks.
The linked thread function ABI returns its independently computed DAIF but
does not emit its five original MRS/MSR events; those are checked by the
saved original-word target. The C comparison does not copy target events.
Targets and C output were saved before comparison. Guest/Unicorn reruns0,
allocation-return services0 and callee-write replay0. A checker PC-scope
correction consumed cached C output, without rerunning its algorithm.

The new `--factory-architecture` bridge instead calls
`runtime_thread_factory_with_architecture`. The outer protected-region C
also reads actual DAIF at its disable point. The resulting
`factory-architecture/checks.json` matches all9 actual architecture actions
and complete events/values/inputs/domain, plus the same739 ordered writes,
6348472B RAM and strict9C150 boundary. Each MRS/DAIFSet is emitted by its
real C branch/call site. There is no event-list input or event replay.

`complete/checks.json` closes the actual full `A3988` call, cut immediately
before stage36's real caller-return PC `8564`. The `--lifecycle` bridge
links the real factory architecture API, `runtime_scheduler_priority`
from `mmu_runtime_scheduler_init.c`, and `runtime_thread_control_reference`.
The original caller publishes `50AB00=D8AC0`; real priority code changes
base/effective priority `3E→3F`; real command9 resolves the registry and
changes worker+2B `1→2`; the original tail clears `50AC29` and returns0.

All761 normalized ordered nonstack stores,6348472B scoped RAM and20 actual
C architecture callbacks/events match. Current remains4, DAIF remains2C0,
and Device position63 contains only the two independently admitted fresh
control transactions for this scope. Native scope comparison excludes the
later `A3BCC` callback and `9C350` registry-reserve path. No later RAM is
an execution input. The complete new C mode ran once; guest/Unicorn0.

Command: `python research/ane_ap_notify/mmu_runtime_service_table_check.py
--stages actual-finite-device-caller-36-code-a3988
actual-finite-device-caller-37-constant-9684
actual-finite-device-caller-38-control-read32-a56a4
actual-finite-device-caller-39-code-9b200
actual-finite-device-caller-40-code-9c150
actual-finite-device-caller-41-code-9bc20 --lifecycle --stop-pc 0x8564
--output ../../ane-mmu-runtime-service-table/complete`.
