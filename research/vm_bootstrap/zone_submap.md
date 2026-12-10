# VFS own-Bus zone-submap prerequisites (21G93)

`zone_submap_check.py` continues the retained VFS component input, rather
than importing a VM/ANE Bus. Result: **3811 newly interpreted target
instructions**, complete native/raw Frame, RAM, defined-byte and ordered
read/write equality. Independent readable C matches all persistent RAM in
each of the three forks. No previous permanent-inventory case is replayed.

Input:
`P/runs/vfs-permanent-inventory/permanent-expander-real-vm-boundary.json.gz`.
Its active permanent expander remains paused at `802dc30`. Its retained
`paused_submap_constructor_frame` is the actual `zone_submap_init` caller
at `80c8e84`, with its own stack and PAC identities. It has already executed
the early-map owner registration: count1/owner=`zone_submaps[0]`. Repeating
the entire initializer would register the owner twice. This case instead
resumes the caller's pure global-load/argument block at `8732308` and its
real `8732328 BL 80c8e84`.

Three separately saved component forks expose the actual lifecycle gap:

1. **Retained caller → kmem_suballoc → real zone15/17 allocation →
   vm_map_enter.** Target produces map `fffffe000ac2afc0` and holes
   `fffffe000ac318a0`. The retained parent `17000` is an old finite fixture,
   with min=max0 and no real kernel-map initialization history. Actual range
   validation returns `KERN_INVALID_ADDRESS=1`; `KMS_NOFAIL` reaches the
   actual panic call `872d078`. The new submap is not published.
2. **Explicit kmem_init function ABI on the original own-Bus input.** Entry
   `8733e94`, private stack `400000..40ffff`, start=end0 (unused diagnostic
   ARM64 arguments), explicit component return marker `90000`. Real target
   allocator creates a kernel map and hole, then target stores its bounds
   `[fffffe0000000000, fffffe8fffffffff]` and publishes `kernel_map` at
   `7ad2798`. Its first real permanent reservation links entry
   `fffffe000ac2c1d0`, then stops at `80d7b88`: `pmap_pt_attr=0`, read `4c`.
   A distinct two-word caller probe at `8732308/0c` reloads the new map
   from that actual global. The initializer remains paused; the probe is
   not its return or a continuation of the earlier panic fork.
3. **Earlier pmap prerequisite on another original own-Bus fork.** The real
   Args-copy slice `814f6f8..814f718` consumes this Bus's retained SPTM Args
   at `fffffff0270a5018`. The real root writer `814ffc8..814fff8` publishes
   root PA `800024000`, translated by the actual same-domain region table
   to VA `fffffff027024000`. That page remains an SPTM root. Explicit
   `pmap_bootstrap@8141acc(vstart=0)` uses private stack `410000..41ffff`;
   vstart0 is a diagnostic function argument, not a produced boot address.
   The target publishes native pt_attr `fffffe00079d85b0`, allocates compact
   ID0, and stops exactly at **`814ca60`, 8-byte `mem_size` read
   `fffffe000ab9bfb0`**. This field is marked unavailable because the actual
   BootArgs-dependent arm_vm_init writer has not run. Its BSS storage0 is
   not accepted as a boot output. pmap_bootstrap has not returned and the
   paused kmem initializer is not resumed with this partial output.

The forks preserve permanent expander `3efe20`, prior zone16 expander
`28fc60`, preemption4, the held page, old fault/wakeup Frames, and zero
`zone_submaps[0]`. They require the original native BootArgs memory-domain
provenance before a valid pmap→kmem_init→zone_submap_init ordering can
finish. The old 4MiB LAB interval is not substituted for target DRAM.

Target image is
`P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`. The
recipient-local StrictImage uses this exact image's member headers and
format8 fixup provider. Accepted 21G93 code/data bindings justify reuse of
the cumulative engine; software PAC tokens, writable overlays and RAM
remain recipient-local. The immutable fixup-byte index is shared between
forks to avoid allocating four million identical entries per view.

Build/run, from R under the existing WSL venv:

```sh
python research/vm_bootstrap/zone_submap_build.py --artifact-root "$P" --run-root "$P/runs/vfs-zone-submap"
python research/vm_bootstrap/zone_submap_check.py --artifact-root "$P" --run-root "$P/runs/vfs-zone-submap"
```

The initial new run completed the first five raw segments and their C
comparisons, then exhausted its 2GiB process limit while constructing a
third duplicate immutable fixup index, before executing any pmap segment.
After sharing that immutable index, `VFS_SUBMAP_PHASE=pmap` executed only
the remaining three new segments. No completed target segment was rerun.

Outputs are in `P/runs/vfs-zone-submap/`: `checks.json`, one cumulative
`native-effects.jsonl.gz`, individual compressed continuation checkpoints,
the accepted engine/receipt, and the new small C library. Readable C reuses
the already documented independent allocator/map semantics in
`early_vm_inventory_readable.c`, `readable.c`, and
`bootstrap_readable.c`; only the caller global-reload glue is new.
