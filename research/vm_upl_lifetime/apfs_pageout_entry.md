# APFS pageout entry on the registered component Bus

The existing `research/apfs_pageout/pageout_prefix.c:25` already recovers the
ordinary UPL algorithm through cluster_pageout, and `SEMANTICS.md` identifies
the target fields. Its older callbacks omit access PCs and depend on external
helper execution. The new `apfs_pageout_entry.c` is the exact current Bus
frontend, retaining those semantics rather than creating another normalized
filesystem model. It implements the actual short vnode accessors, entry
checks/early errors and a strict next-call interface. Full APFS operation
coverage is not claimed for this new frontend.

`apfs_pageout_entry_reference(bus,x31,incoming_sp,return_pc,profile,invoke,
opaque,result)` accepts the saved original callee Frame's X0 argument-record
pointer and real caller return. Profile7 explicitly retains the same
serialized/PAuth-inactive/opaque-return software ABI as the parent caller.
No CPU bank, inode, mount or filesystem result is introduced. The C function
ABI excludes private callee-save/PAC stack scaffolding; its live scratch
slots remain Bus writes and missing fields stop at their exact load PCs.

## Newly executed result

`Q/apfs-pageout-entry/input.json.gz` comes directly from the unretired
`A74492C` Frame and final blocks in
`Q/vfs-vnode-pageout-registered/registered-default-pager-operation-predecessor-pageout-target.json.gz`.
The original pageout/registration/publication prefixes were not rerun.
The entry's actual successor performs:

1. `A744954`: load vnode from the existing caller VNOP record+8.
2. `81D0FB4`: vnode_mount loads vnode+D8, which is zero on this Bus;
   `81D0FD0` returns NULL along its actual branch.
3. `81CFF50`: vfs_fsprivate attempts the8-byte mount+8F8 read and stops.

**PASS: 19 new original words, 2 successful nonprivate reads, 0 nonprivate
writes, 46,113 compared bytes.** Full same-input persistent RAM, ordered
accesses, architecture/Device and exact strict status/PC/address/width match.
The escaped64-byte argument record in the retained caller stack is included.
The earlier broad stack exclusion and its smaller comparison are preserved
in `checks-before-escaped-record.json`. The expanded comparison consumes only
the already-saved original/C results through `--compare-only`; guest and C
execute zero additional times. No architecture
events or Device transactions occur. The checkpoint retains both the actual
strict Frame and its before-load Frame, plus all original Bus blocks.
This vnode has a valid reference and its operation table published by actual
writers, but insmntque/mount association is not yet complete in this
component ABI. Its fsnode+E0 is also zero and has not yet been consumed.

`checks.json`, `C/checks.json`, `C/C-target.json.gz` and `C/difference.json`
are saved under `Q/apfs-pageout-entry`. The raw target was stored before C
compilation and comparison. `source.json` retains the original full APFS
Text range `[A74492C,A7451A0)` and three short accessor windows; mapping that
Text is not execution of its unvisited branches.

The new C frontend's later gates retain strict calls for optional tracing,
diagnostics and `vnode_isrecycled@81D1134` (callsiteA744A18). If that last
callee genuinely returns, the current frontend stops atA744A1C rather than
manufacturing the subsequent lock/cluster path. Current validation exercises
only the precise missing-mount prefix above. Linking the C needs only
`apfs_pageout_entry.c`; headers use the existing shared Bus/call declarations.

## Next actual producer

`research/vfs_mount/association.c:75` exposes
`vfs_insmntque(services,base,thread,vnode,requested_mount,result)`;
`association.py:enter` selects the target entry81A03E8. The actual
vnode_create caller block is81A46B0..81A46CC. As documented in
`research/vfs_mount/README.md:22`, PACDA81A0444 and store81A0448 produce
vnode+D8 while also publishing vnode/mount list links, holds and references.
This is the appropriate next ordered producer, before APFS dispatch, using
an actually initialized same-Bus mount/queue/lock. The old finite filesystem
RAM and SoftwarePAC identities are not inputs to this new case.
After association, mount+8F8 still needs its real fsprivate producer
`vfs_setfsprivate@81CFF58`, and inode publication/volume backing remain
separate dependencies. A NULL mount is not supplemented at the consumer.
