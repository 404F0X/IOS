# Executable IOMallocTypeImpl / external typed-allocation front end

`iomalloc_type.c/.h` implement both complete target front-end functions:
`IOMallocTypeImpl@[85ECCDC,85ECCF8)` and
`kalloc_type_impl_external@[8027108,8027198)` in the M4 build 21G93 KC.
All PCs here omit `0xfffffe0000000000`.
Public source is XNU `xnu-10063.141.1`, `iokit/Kernel/IOLib.cpp:1206–1232`
and `osfmk/kern/kalloc.c:2561–2580,2817–2829`; actual target lowering and its
constant/mask choices follow the bound 21G93 words.

## Callable interface

```c
int iomalloc_type_reference(const mapper_bus *bus, uint64_t entry,
    uint64_t view, uint64_t flags, uint64_t return_pc,
    service_table_invoke_fn invoke, void *opaque,
    iomalloc_type_result *result);
```

`entry` is a full KC VA. The wrapper entry derives flags from the same Bus's
`view+28`; the external entry takes explicit W1 `flags`. `return_pc` is the
real caller LR. The C model describes function-ABI effects and preserves the
actual nested allocation call/stop; private registers and the stack prologue
are executed in the raw-word check under an explicit PAC-opaque caller ABI.
The same `mapper_bus` and `service_table_call` types are already used by
`ane_ap_notify/driver_handshake.c` and other AP component front ends. An invoke
adapter can call this API with the incoming view and caller return PC, then
propagate `value/status/returned/stop/missing/width` to its existing result.
The API does not construct a replacement memory dict or architecture bank.

The wrapper's flag bit `0x10` chooses `4` versus `0x8004`. The external
function first reads `view.zone@+0`. On the nonzero-zone branch it reads
`view.stats@+8`, requests actual `TPIDR_EL1` through
`MAPPER_MRS(pc=802712C, operand=D538D08B)`, then reads
`thread+1A0 → cpu_data`, its signed 16-bit CPU ID and
`stats + (uint32_t(cpu_id)<<14) + 1C`.
The UBFIZ width/zero extension follows the original instructions.
Nonzero accounting selects the original zone; zero accounting reads
`view.zshared@+30`. Allocation flags are `(W1&7)|D1000`, with an additional
`40` for the shared selection.

The actual zone call is
`8027160 → 8088EB0(selected_zone, stats, allocation_flags)`, returning to
`8027164`. If the caller explicitly provides a zero zone word, target
`802716C` reads `view.kt_size@+2C & FFFFFF` and calls
`802718C → 8026C54(KHEAP_DEFAULT@7A93B10, size, flags, NULL)`, returning to
`8027190`. Missing zone bytes produce a strict read stop at `802711C`.

Missing reads return status 1, missing architecture input status 3 with the
raw MRS word and width 8, and an unavailable actual allocation callee status
4 with its exact pending target, argument mask and return PC. Invalid entry
returns status 5 without a Bus access. A supplied real callee implementation
can complete the function; this experiment supplies no allocation-success
callback and executes no successful allocation.

## New saved results

`Q/typed-iomalloc-type/checks.json` records
`PASS_NEW_IOMALLOC_TYPE_FRONTEND`: **9 new ABIs / 166 original-word steps**,
all compared with independent C. They cover wrapper `4/8004` selection,
private/shared stats selection, direct external flag masking, an explicitly
zero-zone size-mask fallback, and missing flags/zone/stats/percpu/TPIDR inputs.
The supplied zone/stats/CPU pointers are explicit bounded software function
inputs; their startup production is outside these cases.

`source.json` binds both whole functions and the strict callee-entry words.
`inputs.json.gz` records sparse metadata and the finite MRS inputs. Each
`*-target.json.gz` was saved before C execution; `targets.json.gz` is their
index. `C/*-C-target.json.gz` preserves each C result before comparison.
Checks compare every ordered nonstack access, all nonstack input/output
bytes, independent MRS events and position, exact strict stop, and all defined
actual allocation arguments/return PCs. Raw stack writes remain in the target
evidence. The first C build diagnosed a longjmp-clobber warning; the effective
flags local is volatile, and the strict build then passed before any C case ran.

```text
python -B research/typed_heap/iomalloc_type.py
python -B research/typed_heap/iomalloc_type_check.py
```

Saved accepted cases are cached; unchanged old typed/AVD/handshake inputs were
not replayed. No original AP or firmware Bus was modified.

## Remaining native connection

The three handshake views `7C2C7B0`, `7C2C830`, `7C2E030` are not connected to
this new component's software metadata. Their real first flag reads are
`7C2C7D8`, `7C2C858`, `7C2E058`; subsequent zone/stats/percpu state must come
from their own Bus. Real assignment remains
`80269CC..8026BF4` (`kalloc_type_assign_zone_fixed`), with writes at `8026A78`
(zone), `8026AE8/8026B0C` (stats), and `8026B28` (shared/signature).
The existing parser/budget/zone producers supply the integration route; this
front end neither substitutes cold zero metadata nor supplies zone inventory.
