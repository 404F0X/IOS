# MAC-label allocation and protected initialization

The target mount constructor calls8707C90 with owner=mount+9C8, flags0 and
setup block7AD5D60. This is mac_labelzone_alloc_for_owner in the public
security/mac_label.c, using reserved readonly zone4.

The implementation accepts these exact entries:

- 8707C90: complete MAC entry, copies the actual32B KC empty_label to its
  stack and reaches the actual zalloc_ro call8707CD4→808DE5C.
- 808DE5C: actual readonly allocator wrapper. It reads zone4.stats at
  AB61248, then requires genuine allocation and actual RO type validation.
- 8707CD8: explicitly separate owned-label postallocator interior. X0 is
  raw32B caller storage; X19 and X21 retain the actual setup/owner values
  from the allocator-call Frame. The native allocation remains pending.

The owner store8707CDC only executes in the separate postallocator branch.
The native preallocator path has copied empty_label but has not yet stored
its owner. Source template bytes are public, including the owner field.
The target element is readonly; it is never made a writable alias.

The RO stack-source path808DF94 is shared with thread_ro initialization.
MAC source=its real escaped template, size20, validator FP=MAC SP-10; the
existing exact validator therefore handles808DFF8 and the first actual
VA→PA query87269A4. This is shared C semantics, not a successful RO-copy
service. Native zone allocation, RO copy, setup callback and full mount
completion remain unresolved. Only the listed executed paths are verified.

## Experiments

Q/mac-label-initialize/checks.json reports
PASS_MAC_LABEL_TO_ZONE_AND_PROTECTED_COPY_DEPENDENCIES.

| Case | New original words | Stop |
| --- | ---: | --- |
| Actual retained mount→MAC entry |18|808DE5C allocation call|
| Actual same-Bus allocator continuation |10|808DE84, missing zone4.stats AB61248/8B|
| Independent raw-RO postallocator ABI |26|808DFF8, missing runtime stack size|
| Same postallocator after earlier actual stack_init |62|87269A4, missing7AD6468/1B|

116 newly retired original instructions match independent C in ordered
public accesses, applicable RAM, precise strict tuples and call bindings.
The last case compares65,970 applicable RAM bytes and nine public accesses.
All32 destination bytes remain CC before protected copying.
The73-word stack_init producer uses an explicit empty-command-line software
boot_args ABI. Its entry GPR/SP/NZCV/SIMD and every ordered read match the
previous experiment, so original execution is reused via read proof. C
recomputes its actual stores on the recipient Bus. Runtime stack size is
produced by stack_init; no file zero or numeric substitute is installed.

The original mount and allocator Frames are actual ancestors. The raw label
branch is an independent interior ABI, not a claimed allocator return.
The raw oracle now has an explicit method_return independent of live X30:
this preserves the true BL return8707CD8 at the interior entry while using
the outer mount return81A2384 as the observation endpoint. Failed loads
retain their precise pre-fault Frame. Private save slots are excluded; the
escaped32B template is always compared.

A preprocessing attempt rebuilt the entire memory dictionary for every
new stack byte. After observing64s elapsed/58s CPU in that admission loop,
it was interrupted, changed to one dictionary build and resumed from the
saved first three targets. No prior original scope was reexecuted.
The diagnostic remains in preparation-cost-diagnostic.json.

Run in the WSL project venv:

```text
python -u -B research/vm_upl_lifetime/mac_label_initialize_check.py
```

The zone4 source/startup chain is documented separately in mac_label_zone.md.
Real ZALLOC/FIRST zone_init must create permanent zone1/2 and metadata;
zone4 later obtains its stats from zone2. Data/shared heaps also need
permanent-zone pages. Their inventories remain separate from VM map zones.

The shared original-word oracle now derives a pending call's PC from its
actual last retired B/BL/BR/BLR instruction, including authenticated variants.
A tail B preserves LR, so LR-4 names the outer BL rather than the wrapper B.
Saved APFS808DE30→8088EB0 and MAC8707CD4→808DE5C traces verify both cases
without guest/C execution; prior raw outputs are preserved. Evidence:
Q/mac-label-initialize/callsite-metadata-checks.json.
