# Actual free queue to vm_page_grab_options

The M4 iPadOS 17.6.1 21G93 target binds
`vm_page_grab_options(options)` at
`FFFFFE000810C2F0..FFFFFE000810CBA8` through `LC_FUNCTION_STARTS` and the
`8086068` call in `zone_expand_locked`. The ordinary per-CPU cache/refill
algorithm matches public `xnu-10063.141.1/osfmk/vm/vm_resident.c:3191`.
`810BEB4` is the separate low-page-preferring path, with a fallback tail to
`810C2F0`; it is not implemented here.

## API

`vm_page_grab_reference(bus, options, return_pc, profile, invoke, opaque,
result)` executes the ordinary grab body. `options=0` selects the default
entry contract. It consumes the current Bus's thread, per-CPU offset/cache,
free queue, counters, policies and physical metadata.

`page_grab.h` defines a separate stable result containing the pending call,
the reused real `page_release` mutex-unlock result, value/stop/missing and
access counters, plus `thread, percpu, free_head, page, physical, refill,
color, stolen` and `status, returned, refilled, grabbed`.

Implemented code includes preemption accounting, the empty-cache fallback,
free-mutex acquisition, reserved-pool checks, ordinary color selection and
queue unlink, magazine link/qstate production, cache publication, real mutex
unlock reuse and restart, per-CPU pop/statistics, and reached physical checks.
Contended acquisition, delayed-page calls, task lookup and inflight-unmap
operations retain their genuine calls. Empty/reserved-only branches retain
precise interior boundaries rather than producing a page.

The physical checks translate the already reconstructed dense/sparse search
in `research/apfs_pageout/shared_metadata_readable.c` into ordered Bus reads
at each original PC. They include `8726FF8` inflight and `8726E18` last-mapping
queries; metadata comes only from this Bus. Their private one-byte output
locals are C locals. DMB ISHLD emits `VM_PAGE_GRAB_DMB=11` with the original
instruction `D50339BF`; its receiver must explicitly accept that request.
No metadata success or hardware effect is inferred from a missing receiver.

## Same-Bus new experiment

The producer is the saved successful target
`Q/vm-page-free/real-two-inserts-two-full-free-unlocked-calls-free1-target.json.gz`.
It has actually run two inserts and both complete free calls; its free queue
contains page0 then page1. Its current thread, CPU bank, physical page bytes,
queue links/head, free count and mutex state are inherited directly. No
producer instructions are reexecuted.

Two new original targets were saved before the independent C runs:

| New input | Retired words | Actual result |
| --- | ---: | --- |
| Unchanged free-producer Bus, new grab ABI | 29 | `810C364` strict per-CPU read |
| Explicit software per-CPU entry ABI | 147 | global dequeue, then `8727000` strict metadata read |

The inherited `thread+198` was raw `CCCCCCCCCCCCCCCC` storage. Consequently
the unchanged input stops at VA `CCCCCACCD7814E6C`. The second input explicitly
declares `thread+198=0`, an empty per-CPU cache, start color 0, delayed count 0
and magazine limit 2 **before** entering the function. These are finite
software entry inputs, not native per-CPU production.

On that second input the original instructions actually:

* decrement `vm_page_free_count` from 2 to 1;
* select page0 `FFFFFE0016100000` from the same produced free queue;
* replace the free head with page1 and update page1's previous link;
* clear page0's queue links and change qstate 3 to local-free qstate 4;
* enter `8726FF8` with the page's inherited physical address;
* stop reading absent readiness byte `FFFFFE0007AD6468` at `8727000`.

It has not yet published the magazine or returned a grabbed page.

`Q/vm-page-grab/C/checks.json` records **2 cases / 176 new retired words**,
both C first-execution PASS. All applicable declared RAM, nonprivate ordered
accesses, architecture requests and strict stop/detail match the originals.
Only private callee spill storage `SP-0x200..SP` is excluded; this C API is a
function-effect ABI rather than a full GPR/SIMD frame model.

The initial empty-cache fixture incorrectly treated the raw CC offset as an
initialized value, producing Python block addresses above 64 bits. Its input
and raw target remain preserved in `inputs.json.gz` and the original target
files. `initial-fixture-correction.json` records the correction; the accepted
new entry input is in `corrected-percpu-inputs.json.gz`. No C was run on the
incorrect fixture, and no saved target was overwritten.

## Next real dependency

The full free-to-grab return requires the same physical domain's real
libSPTM metadata producer. `7AD6468` readiness, dense range/table and sparse
inventory must be produced by that ancestor. The current tests supply none
of those fields. In particular an AVAILABLE kind0 frame makes the actual
last-mapping query return status4; its ownership must follow the real producer
and transition path before a successful ordinary grab is expected.

The later metadata/query, DMB receiver, magazine publication and returned-page
paths are implemented for that integration but have not been executed by
these two strict-prefix cases. Their next new input belongs to the ordered
same-domain ancestor, not to an injection at the current active grab frame.
