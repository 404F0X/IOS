# Rootmount initialization on the shared Bus

`vfs_mount_initialize_reference` starts at actual postallocation interior
`fffffe00081a222c` in build21G93 (`vfs_rootmountalloc_internal`). Its explicit
interior ABI is x0=raw mount storage, x20=device-name pointer,
x21=software vfstable carrier, and SP=an independent writable root frame.
The checked ABI has x29=SP+0x30, other registers zero and an opaque x30 stop.
This stage supplies no native mount allocator return or completed mount image.

The default boundary is actual `fffffe00081a2370`. At that instruction the
real defaults, mutex/rwlock initialization, vfs_busy, three queue heads,
vfstable/vfsops pointers, flags, vfstable reference increment and name/device
strings have executed. The next instructions prepare MAC label arguments;
`81a2380` calls `8707c90` with x0=mount+0x9c8, x1=0,
x2=kernel+0x7ad5d60. `boundary_pc=0` retains that real pending call. This is a
partial initialization producer, not a complete mount constructor or root mount.
No MAC label allocator success is provided.

Profile7 explicitly selects serialized LSE, PAuth inactive and an opaque caller
return. Original PACDA executes on the existing Unicorn CPU3 inactive-PAuth
oracle; no PAC token table or hardcoded original PAC interception is imported.
Atomic read/write ordering follows that oracle, including same-value CAS write
beats. All persistent memory and TPIDR operations carry actual target PCs.
The actual802CA00 slow unlock delegates to the existing
`vm_page_release_unlock_reference` on the same Bus. Unknown callees retain a
`service_table_call`; read/write/architecture failures retain their fault PC,
address and width. Successful services must be supplied explicitly by a caller.

## Integration helpers

`mount_initialize_check.declare_inputs(k,c)` appends virgin mount/stack storage,
an explicit software vfstable(name `apfs`, flags0x200080, raw ops pointer),
device string and actual cold image bytes. It returns geometry and stores it in
`c['mount_initialize_geometry']`. It never fills mount queues or locks.
This carrier does not claim native filesystem registration provenance.

Default mount=kernel+0x17600000, vfstable=kernel+0x17610000,
devname=kernel+0x17611000, ops=kernel+0x17612000,
stack=0x9600000..0x9604000, SP=0x9603e00.
Geometry includes `mount`, `vfstable`, `devname`, `ops`, `sp` and
`private_ranges` for applicable-RAM comparison.

`stage_abi(c,boundary=BOUNDARY)` returns entry/registers/SP/Q/NZCV and
boundary/profile metadata. Its x30 equals the requested boundary (or the opaque
return for boundary0). `bind(k)` returns `(words, decoded, source_receipt)` from
actual KC function-start scopes. `Result` is the ctypes definition matching
`mount_initialize.h`. Link mount_initialize.c with page_release.c,
delayed_queue.c and delayed_work.c.

## Saved actual execution and comparison

Run from the IOS checkout:

```
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_upl_lifetime/mount_initialize_check.py
```

Artifacts are in `C:/Users/Color_Fox/apple-research-generated/20261210/vfs-mount-initialize`.
`experiment.json` precedes execution; each `*-target.json.gz` is saved before C
runs, and existing target/C artifacts are never overwritten. Baseline INPUT is
`vnode_pageout_registered_check.initial_inputs(k)[0]` extended only by the above
raw function inputs. No old completed mount/RAM/PAC checkpoint is restored.
Private root stack bytes are excluded; instruction access sizes above8 bytes
are compared as ordered eight-byte Bus beats. All other declared RAM bytes,
architecture events and strict boundaries are compared.

`checks.json`: PASS_RAW_MOUNT_INITIALIZATION.

| Case | Actual words | Ordered applicable accesses | Applicable RAM bytes | Actual stop |
|---|---:|---:|---:|---|
| raw-initialize-to-label-boundary |353|116|65733|81a2370, status0/reached_boundary1/returned0|
| raw-initialize-pending-label |358|116|65733|8707c90, pending actual label callee|
| raw-initialize-missing-vfstable-flags |150|65|65693|81a22e0, read vfstable+0x20 width4|

For reuse, the default CPU ABI/input and target are respectively
`raw-initialize-to-label-boundary-input.json.gz` and
`raw-initialize-to-label-boundary-target.json.gz` in that directory.
The missing-flags case removes those raw input bytes before either run; it
preserves all real writes preceding the read failure. These are new original
executions (861 instructions total), with no old passed scopes rerun.

Native mount allocation, label allocation, subsequent constructor callbacks
and successful complete mount construction remain outstanding dependencies.
