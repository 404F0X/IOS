# Runtime callback registration

Hypothesis before C execution: target `955BC` accepts classes selected by
`0xE0D`, looks up the current head-slot address in the image's `D8820` table,
allocates a 16-byte node, writes callback/NULL, acquires mutex `50A540`, walks
the current next pointers, appends the node and releases the mutex.

`mmu_runtime_callbacks.h` exposes the complete algorithm and a `955F4`
resume-tail entry. Read/write callbacks receive exact target PCs, addresses,
widths and bytes. External-callee callbacks must supply actual same-Bus
allocation/mutex operations; missing inputs stop with exact PC/address and
preserve already performed writes. No node address or successful head-list
content is built into C. Invalid type returns W0=`80000001`. Allocation NULL
follows actual `95648 -> A51F4`, which also requires an explicit callee.

The checker consumes saved configuration targets only. The original first
stage covers the `955BC` entry through its missing `D8838` table-slot read;
the next stage resumes `955F4`, completes the function, executes shared
`A5038` epilogue, returns to `84B0`, then stops at `96AFC`. C models the type
filter and `955F4..9563C` algorithm; stack saves/restores are outside scope.

External allocator/mutex calls are explicit cached-subcall inputs in this
check: their saved original accesses and actual allocator receipt are
consumed in order. Their algorithms are not independent C implementations.
C's direct node/head writes, reads and service arguments are independently
computed; full nonstack RAM is compared after applying the supplied external
effects. The `D8838` cold-file admission comes from this target's existing
file-data range, and address translation walks this target's own tables.
Stack exclusion uses the actual Mach-O stack sections. No original execution,
Unicorn, startup prefix or old input is rerun.

Run with the existing WSL Python environment:
`python research/ane_ap_notify/mmu_runtime_callbacks_check.py`.
Inputs and C outcome are saved before comparison under
`Q/ane-mmu-runtime-callbacks/`; `checks.json` records the resulting scope.

Result: `PASS_CACHED_RUNTIME_CALLBACK_REGISTRATION`. Actual class4 selected
head-slot `50AC58`; C produced node fields `[94B8,0]` at the actual allocator
receipt `D9368` and published `D9368` to the head. Both direct nonstack writes
(24 bytes), all ordered core operations and 6,348,464 bytes of complete
nonstack RAM match. The earlier missing-D8838 read stops at `955F4` as saved.
Three external subcalls use explicit cached original effects. New guest
instructions, Unicorn runs, RAM inputs and parent replay are all zero.

## Independent allocator/mutex mode

New hypothesis before execution: the existing `mmu_runtime_heap.c`
`allocate/take_lock/drop_lock` algorithms can supply every external service
from this same initial Bus, including its native 16-byte allocation. The new
`mmu_runtime_callbacks_heap.c/.h` bridge includes that existing C source;
the common heap module remains unchanged. It supplies A575C's 16-byte wrapper
through 9F4A0/9F300, native mutex operations and boundary-tag allocation.
The mutex wrapper's A56F8 status comparison has no extra ordinary RAM writes.

The new default checker mode `--mode heap` supplies no invoke service,
allocation receipt, target node pointer or callee-write replay. Its C reads
see only cached initial RAM/Frame, admitted image bytes and current own-table
translation. It saves C output before consulting original writes/final RAM,
then compares every nonstack write in order and full nonstack RAM. Existing
receipt-mode results stay in their original files and are not rerun.

Unknown backing, a NULL runtime-heap global requiring first-use initialization,
heap integrity failure, guard mismatch, mutex contention/ownership slow path
and unknown/fatal callees remain strict. The bridge exposes original heap
stop PC and missing bytes in its result; no status is coerced to success.
Heap-helper read/write callbacks use PC=0 because the reused generic C ABI
does not expose per-access PC; original write address/width/bytes/order remain
fully comparable. Build callback core plus heap bridge, without separately
linking a second copy of `mmu_runtime_heap.c`.

Result: `PASS_INDEPENDENT_C_CALLBACK_HEAP_LIFECYCLE`. C independently allocated
16 bytes from heap `50AD40`, returning `D9368`, and published callback `94B8`
through head-slot `50AC58`. All 18 ordered nonstack writes (168 bytes) and
6,348,464 complete nonstack RAM bytes match the cached original. This covers
one allocation, two acquisitions and two releases, with zero receipt/effect
services, new RAM inputs, guest instructions, Unicorn runs or parent replay.
The result, complete C RAM and ordered writes are saved as `heap-checks.json`,
`heap-c-memory.json.gz` and `heap-c-observed.json` in the same output directory.

Saved outputs and both original input targets are preserved in
`recovery-data/20261211-ane-runtime-callbacks.tar.gz` (12 files, 204652 bytes
compressed). Extract relative to Q; the original ANE payload remains an
external firmware input.
