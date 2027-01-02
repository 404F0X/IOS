# Work-cache allocation provenance and real producer

Hypothesis: c4000 is not a runtime slab-produced allocation. Its source is
acquisition_check.py:acquisition_fixture, which declares528 zero bytes and
preloads its address into a fabricated zone100 magazine. The immutable
target view declares logical size520 at+2c, flags62 at+28; its zone's proper
bucket size must be produced by allocator startup, rather than copied from
the fixture's528-byte element. The real allocator
then pops that input. Its old metadata row was explicitly supplied at a0310;
later real zone_early_mem_init replaced the metadata-domain base. Adding a
row to that new domain would fabricate this allocation's missing history.

This new component preserves the strict808d708 free checkpoint, and forks
its same-Bus NEW-explicit-io-clock-input ancestor before work allocation.
It marks only the fixture's dw_ctx_zone zone/stats bindings as unproduced,
without changing their bytes. Real caller80fe604..610 produces view7ad7d60,
flags5 (Z_ZERO|Z_NOWAIT), and calls80275fc. Its pointer must come from real
typed-view publication and slab inventory. NULL has a real stack fallback;
neither an allocation result nor NULL is supplied by the host.

The full fixed-type startup producer is STARTUP(ZALLOC, THIRD), kalloc_init
872d778, then heap zones, fixed type parsing/assignment and private per-CPU
accounting. This experiment invokes its actual no-argument function ABI on
the same Bus with an explicit64KiB stack3d0000. The paused request, mount
constructor and legacy free Frames remain separate. It cannot bootstrap
the entire allocator while its VM submap resources remain unfinished.

Public baseline: osfmk/vm/vm_pageout.c:5670..5717 and9270/9879;
osfmk/kern/kalloc.c:545 (typed-view publisher),1778 (fixed view init),
1965 (kalloc_init); kalloc.h:455 defines the actual typed view.
Target80fe62c writes delayed_owner at+200 and80ffab0 clears it. Free call
80ffac0 passes the actual saved allocation to808d6a0. work_buffer.protocol()
exposes these exact caller and producer contracts for later integration.

## New execution and actual next resource

Only759 new instructions execute: the guarded allocation caller stops at
802760c on missing real view publication; the actual allocator startup
produces the22 size classes at ac14ab8 and maximum8000 at ac14b20. Its real
formatter produces `kalloc.16\0` at3dfe20 and asks8085140 for10 permanent
bytes, alignment mask0, zoneab61000. The12-word snprintf putc84979f8 was
added after its exact missing-code stop; its already executed prefix is not
replayed. All new original/lifted Frames, memory, definedness and ordered
read/write effects match, recorded in checks.json and native-effects.jsonl.gz.

The actual permanent allocator takes its ticket lock and changes preemption
4→5. It reads head98 from zone+9c, then stops **80851c4/error1** on metadata
**fffffdf08abf1704**. This inventory also came from an old finite fixture:
apfs_pageout/spec_check.py:49..53 supplied page260000, head98, stats274000
and the old a0980 metadata row. The later real early-VM metadata-base writer
selects a different domain. Neither the old work row nor this permanent row
is inserted into it. The next producer dependency is permanent-zone page
inventory with matching metadata, before a heap-zone name can be allocated.
This callback is pending with ticket1000144; it has not created heap zones
or returned, nor has fixed initializer872f07c published this work view.

Independent C consumes the saved new target results without raw replay.
It matches all persistent RAM/overlay/definedness and the96 ordered global
store bytes of the size/name prefix, actual10-byte request, and the separate
permanent allocator lock/preemption prefix through the exact missing read.
See readable-checks.json and resource-readable-checks.json.

Outputs: P/runs/vfs-work-buffer. Actual producer continuation:
`allocator-resource-successor.json.gz`; its pending_request retains the
same-Bus pre-work caller Frame from NEW-explicit-io-clock-input. The old
808d708 work-free strict stop stays in vfs-root-new-reconstruction. Once
real allocator publication and inventory exist on this Bus, that saved
pre-work caller must reread the view and obtain the new pointer itself;
the paused c4000 free Frame must not receive a replacement register value.

Build: work_buffer_build.py --artifact-root P --run-root OUT.
New execution: work_buffer_check.py with WORK_BUFFER_PHASE unset, then
WORK_BUFFER_PHASE=continue resumes the saved exact formatter boundary.
C-only checks use work_buffer_readable_check.py; WORK_BUFFER_REFERENCE=resource
selects the permanent-resource prefix. Each phase refuses to overwrite its
already saved check result. Existing root/pageout/VM cases are not invoked.
