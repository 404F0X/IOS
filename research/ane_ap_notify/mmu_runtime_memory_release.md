# Actual method-heap classification and release

API: `runtime_memory_release_reference(bus,pointer,return_pc,daif,profile,
invoke,opaque,result)`. Entry is actual93B4C, the result layout is
`channel_ipc_result`; profile1 declares serialized single-PE component
execution. Pointer, current thread, method heap/ranges, lock and boundary tags
are read from this same Bus. The function classifies through93974 twice,
recognizes the AB5C155A aligned-allocation header, locks50A418 and runs9A17C
free/coalescing/sorted-list insertion. Unknown runtime fallback stays a real
9F7AC pending call with pointer argument. No allocation/free result service
or target-final RAM is used. As a void release routine its normal observed X0
is0 from actual9B988→A51D0; C exposes that incidental return value.

Evidence-directed fix: old `actual-scratch-coalesce-difference.json` index54
showed9A318 reading the previous block before9A1F0 read the current block.
The original executes9A1F0→BL9A318; the generic C expression added two
callback calls with unspecified operand evaluation order. The proven ordered
temporaries are now in the common mmu_runtime_heap.c release_block, shared by
this component and other heap callers. This wrapper reuses that single9A17C
algorithm; its temporary private duplicate was removed during integration.
The new empty-channel composed scope checks this shared version; the three
accepted release inputs remain cached.

The three raw targets and initial inputs in Q/ane-runtime-release are immutable.
The first input applies a new explicit release function ABI to visited/scratch
allocations produced by the prior host construction and preserves the missing
ownership range. The latter two explicitly declare a coherent single
range inventory; scratch starts after the actual visited release. These calls
are component inputs, not a captured native caller continuation.

The checker executes only the corrected scratch C, saves a new
`actual-scratch-coalesce-C-ordered-fixed.json.gz` before comparison, and uses
the existing first C and visited `-C-return-fixed` outputs for the unchanged
cases. All older C outputs/differences remain saved. It compares complete
nonstack RAM, ordered nonstack reads/writes, actual X0/stop/missing fields,
Device state, architecture events and DAIF. Full raw Frames remain in targets;
the C model has a function-ABI scope and omits private stack stores.

Result: Q/ane-runtime-release/checks.json is
`PASS_ACTUAL_HEAP_CLASSIFICATION_RELEASE`. This repair executed scratch C
once, reused two already saved correct C outputs, and executed no raw guest
or Unicorn input. Existing raw evidence covers686 instructions:

| Input | Original words | Ordered beats (read/write) | Complete nonstack RAM | Result |
|---|---:|---:|---:|---|
| actual-allocation-missing-range |46|5 (4/1)|21092B|939A8 missing50A410/4B; acquired lock remains in the strict state|
| actual-visited-release |290|52 (38/14)|21112B|returns900000, X0=0|
| actual-scratch-coalesce |350|75 (52/23)|21112B|returns900000, X0=0; actual boundary-tag coalescing|

Device state, DAIF200 and architecture events also match for all three.
Inputs, complete raw Frames, ordered accesses and old failed C/difference
files remain in Q. New source-side experiment is ordered-access-experiment.json;
new C observation is actual-scratch-coalesce-C-ordered-fixed.json.gz.

Compile mmu_runtime_memory_release.c as one translation unit; it internally
reuses the object-registry/heap implementation under private export names.
No additional heap/object-registry object file is required. Public release
entry takes the actual pointer and caller return PC, not an entry enum or a
supplied free result. Status1/2 identifies missing Bus read/write, status4
preserves unsupported/assert/external-invoke boundaries; earlier effects stay.

Executed from R using the existing WSL venv:

```text
python -B research/ane_ap_notify/mmu_runtime_memory_release_check.py
```

Future live use requires the current Bus's real method-range inventory and
its owning heap/lock/thread state. More than four recorded ranges preserves
the original assertion boundary; unavailable runtime free9F7AC stays strict.
