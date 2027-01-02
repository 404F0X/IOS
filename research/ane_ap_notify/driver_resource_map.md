# Shared-resource IOVM helper and real disabled tracing

Experiment: implement all21G93 `[8EA7B0C,8EA8034)` control flow, connect the
same Bus to factory8EA7410, and execute the actual84197D8 disabled tracing
branch. New finite software method/interior inputs may supply source fields,
stack guard and TPIDR; no allocator, pool result, IOVA or map success is supplied.
Expected: original words and C match precise missing reads/callees, ordered RAM
effects, descriptor16-bit update and actual architecture operations. New targets
and inputs precede C; old eight factory ABIs and old AP/runtime cases stay cached.

Public baseline: local fixed XNUxnu-10063.141.1,
`bsd/kern/kdebug.c:740..764` (kernel_debug/internal gate),
`iokit/Kernel/IODMACommand.cpp:142..162` (withSpecification),
`:393..442` (setMemoryDescriptor/autoprepare),`:1268..1274` (genIOVMSegments),
`iokit/IOKit/IODMACommand.h:304..340,362..418`.
Target branches and PCs, not source-version identity, define this binding.

The helper chooses primary368/secondary370 stock using signed variantE118,
thresholdC0 and actual360 mapper equality; selects32/64-bit segment output
at70; sets descriptor+40 bit0 through actual86685FC/86685F0 leaves when X5
does not request bypass. It binds real IODMACommand setMemoryDescriptor,
genIOVMSegments, allocation8656AF0 and error/retry/stock-return calls via strict
target/PAC arguments. Stack-guard reads/check and all final stores are computed
from its own Bus and stack; unproduced segment data is never invented.

Trace84197D8 reads explicit TPIDR_EL1 (MRS84197DC), actualthread+498 when
nonzero, emitglobalAB34E2C and enableglobalABA4430. If either gate is0 the
original841A514 branch actually returns. If both are nonzero C stops841A554
before the unimplemented enabled emitter. This is a real disabled branch,
not a logging sink. Profile values in new inputs are independent software
inputs and do not establish native AP tracing state.

`driver_resource_chain_reference` composes the unchanged source-shaped
factory C, real trace and helper on the same mapper_bus. Unknown IOSurface,
VM/IOVM, pool and collection methods retain their exact callee/input boundary.
No native AP865E3B8/kernel_task or firmware GPIO88F4 observation is supplied.

Results: `Q/ane-driver-resource-map/checks.json` is
`PASS_AP_RESOURCE_MAP_AND_REAL_DISABLED_TRACE`:11 new finite ABIs,410 actual
target instructions and independent C agree on precise stops, all nonstack RAM,
ordered nonstack accesses, PAuth and MRS events. The previous eight factory
cases were not executed. Inputs, target Frames/RAM/events and C outputs are
saved separately in `inputs.json.gz`, `targets.json.gz` and `C/*-C-target.json.gz`.

Actual executed scope:

- Five trace cases cover missing TPIDR, null/non-null current-thread disabled
  returns, missing thread+498, and the enabled-emitter strict841A554 boundary.
- Full helper reaches real guard84197D8 tracing and variant/association decisions:
  missing guard pointer7C26E40; missing driver+360 at8EA7BA4; missing primary
  stock+368 at8EA7BB0; missing secondary stock+370 at8EA7C58.
- Explicit post-stock interior8EA7BDC executes the actual descriptor leaves,
  changing+40 from8042 to8043, then stops8EA7CDC reading the command object's
  unproduced vptr. This ABI supplies a command argument, not a constructed or
  authenticated IODMACommand. Its vtable and genIOVMSegments remain missing.
- Full factory8EA7410 now executes the actual disabled trace and reaches
  allocator metadata read8EA7A78/ACBA178. It passes the former trace boundary
  without an external logging-return service.

The remaining helper source branches are C-bound with strict callee/PAuth
interfaces, including withSpecification, autoprepare, segment generation,
failure retry and stock return. They have no original execution receipt in
these eleven inputs; in particular no successful IOVA/address is produced.

Composition API: compile `driver_resource_map.c` (it includes and renames the
factory implementation internally); call `driver_resource_chain_reference`
with the current Bus, actual entry/registers/SP, explicit PAuth and strict
callee callbacks. Its `core` is the existing factory result layout; extra
fields expose actual trace operations, command and computed address. An unknown
current-bank MRS must return0 from `bus.action`; it pauses at84197DC. Trace
gates and thread fields are always read from this same Bus.

Executed commands, with R as cwd and existing WSL venv:

```text
python -B research/ane_ap_notify/driver_resource_map.py
python -B research/ane_ap_notify/driver_resource_map_check.py
```

Next native dependency is the actual typed allocator metadata for the factory;
the mapping helper separately requires real driver stock/mapper associations,
constructed IODMACommand and descriptor prepare/IOVM inventory. The original
AP start's kernel_task and IOSurface/VM dependencies remain the integration
boundary. Gate-enabled trace emission remains strict841A554.
