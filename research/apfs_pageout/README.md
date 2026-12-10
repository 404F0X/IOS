# APFS pageout continuation

The complete registered APFS pageout operation at `fffffe000a74492c` now
executes original-word translations. The finite staged filesystem case reaches
`cluster_pageout -> cluster_pageout_ext -> cluster_io -> VNOP_BLOCKMAP ->
APFS a739908`, then stops at `a739968` on the absent container/superblock
resource. No filesystem operation result is supplied.

The strict continuation of the accepted VM snapshot still has no mount:
`vnode_mount` returns zero and `vfs_fsprivate` faults at `81cff50`, reading
`0x8f8`. This result and the staged construction are separate checks.

`build.py` adds the **whole 541-word APFS operation** (`a74492c..a7451a0`),
fsnode constructor prefix, volume lock constructor slice, XNU zero routine,
mount setter, and complete three-level cluster pageout callers. The explicitly
selected scope has **2,278 words**, including already mapped helper bodies;
**936 instruction addresses** are new relative to the retained maps.
It reuses the accepted R77 and VM pageout maps without executing their checks.
The APFS fileset has no function-start table; its operation extent ends at the
next observed entry, `a7451a0`, already bound by R77 as pagein. Original bytes
and address/mnemonic correspondence are emitted to `target.asm` and
`source-receipt.json` under the run root.

## Produced state and explicit inputs

The staged check retains the acquired UPL and original operation argument
block. These new state writes execute actual target bodies:

- `7fc0c00` zeros a raw `0xa5` volume allocation. Size `0x22e8` is read from
  the target APFS type-D descriptor at `7f6ad4c`. Its DC ZVA uses an explicit
  architectural 64-byte granule.
- `a708e0c..a708eec` initializes the raw fsnode allocation, its three RW locks
  and mutex, owner zero, header `0x1a80103`, flags bit44, and memory accounting.
  The complete lock constructors execute and increment existing group counts.
- `a7cbcd0..a7cbd94` initializes six volume RW locks and owners, including
  the `+2020/+2030` gate consumed by pageout. This is a constructor slice.
- `vfs_setfsprivate` (`81cff58`) publishes volume at mount+8f8 through its
  actual mutex/CAS path.
- `vnode_create` argument-consumption slice `81a3f7c..81a3fa0` publishes
  the registered vector, VREG type and fsnode pointer at vnode+e0.

Explicit inputs are raw allocations, an existing default-attribute lock group,
a finite mount record with initialized uncontended mutex, a vnode-create
parameter record, an authenticated existing vnode-to-mount association,
fsnode-to-vnode reverse link, and a decoded type8 data-stream xfield containing
size `0x100000`. The mount, data-stream and associations are finite test inputs;
their upstream mount/disk-read producers have not run. The volume's full
constructor and container binding have not run. The staged case is not a
snapshot of an actual mounted filesystem.

All VNOP descriptor ordinals used by the new cluster path are imported from
the existing actual R77 registration output. Only its produced ordinal bytes
in `ab31000..ab39000` are imported; the vector and its software PAC identities
remain those retained in the accepted VM snapshot. Software PAC uses the
existing deterministic test profile.

## Checks and readable semantics

`check.py` runs **7 new original-word differential cases**: strict retained
continuation; volume zero; fsnode construction; volume locks; mount setter;
vnode-private publication; staged APFS-to-I/O continuation. Each compares
GPR/SIMD/PC/SP/NZCV, declared memory, image overlay and ordered memory beats.

`pageout_prefix.c` is an independently structured readable oracle for the
exercised ordinary UPL-present prefix. It calls actual helper bodies against
its own bus and stops at the cluster call. Its persistent vnode, fsnode,
volume, mount, group, thread and UPL equal the translated target prefix; all
seven cluster arguments match and the return sentinel survives the boundary.
This oracle covers the exercised prefix. The complete target operation also
includes the UPL-less scan loop and error/cleanup tails described in
[SEMANTICS.md](SEMANTICS.md).

```sh
cd /mnt/f/QQ下载/zz/projects/IOS
PY=/home/researcher/apple-research/.venv/bin/python
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
timeout 90s "$PY" -B research/apfs_pageout/build.py --artifact-root "$P" --run-root runs/apfs-pageout
timeout 90s "$PY" -B research/apfs_pageout/check.py --artifact-root "$P" --run-root runs/apfs-pageout
```

The imported input module enforces 60 CPU seconds and 2 GiB per process.
`map.so` uses `-O0` to bound compilation of retained maps; `prefix.so` uses
`-O1`. Read `checks.json`, `readable-checks.json` and `staged-state.json` in
the run root. The final saved state has the same Frame/Bus/PAC/architecture
layout as `staged-input.json`, with full writes retained for continuation.

The next staged boundary needs the volume/container binding and its actual
superblock/block geometry before extent mapping can proceed. The continuous
VM case needs the actual vnode/mount/private-state producers connected first.



## Container binding and block geometry continuation

`container_build.py` / `container_check.py` resume
`runs/apfs-pageout/staged-state.json`. The preceding seven cases are reused;
they are never executed by this continuation. New output is under
`runs/apfs-container/`: **303 added original instruction addresses**, seven
new differential stages, and one compiled readable geometry projection.

The source of volume+d0 is now executed: `a781064 LDR X23,[SP,#60]`;
`a781068 STR X23,[X26,#d0]`. This is the actual APFS mount caller's
container binding. The neighboring `a781070` consumes container+c8; the
alternate volume constructor also copies `[volume->parent+180]` to+d0 at
`a7cba8c..a7cba94`.

The target's type1 descriptor at7f6aab0 specifies raw buffer size1000 and
object size4a8, NXSB initializera76d540 and constructora76d300. The new
staged case executes actual object zero, generic object header publication
(`a7f5588..55b8`), complete NXSB header initializer, and the container
constructor's geometry-publication prefix (`a76d300..d3bc`). It produces
container+38 raw-buffer association, c0/c8 header/device pointers,
140=512,144=8,148=1,14c=0 and six request-feature booleans. The actual mount
setter publishes this container to volume+d0. The compiled
`container_geometry.c` projection agrees with these actual written fields.

The explicit new input is a **create-request profile**, not bytes from an
actual mounted disk: requested NXSB blocksize4096, block count100000hex,
UUID bytes01..10, constructor unit512, existing parent identity and backing
device-vnode handle. The NXSB header is written by target code. No disk
extent, mapped physical block or successful I/O result is supplied. The
constructor's remaining locks/cache/thread initialization has not run.

The saved blockmap Frame is resumed by re-executing only its five read-only
geometry-address instructions at a739954..964, so target code recomputes
the address after the real binding. It now loads the produced device pointer
and stops at **a73996c, device204000+4f4**, an undefined device blocksize.
This establishes that the former +c8 pointer is a device association; it is
not the raw NXSB buffer.

That field's real writer is a6fa778, after the default device-provider
callbacka6fa598. The actual default table at7f64ff0 selects this authenticated
callback. Its body issues ioctl40046418 (`DKIOCGETBLOCKSIZE`) through
81d3100 after creating a VFS context. The new case executes its actual
provider-selection/query path and reaches **8027628** inside that context's
allocation, where required allocator statistics are absent (read1c).
No blocksize result has been produced. The next continuation checkpoint
`continued-container-state.json` preserves that provider Frame, memory,
software PAC, architecture and undefined-byte set.

```sh
timeout 90s "$PY" -B research/apfs_pageout/container_build.py --artifact-root "$P" --run-root runs/apfs-container
timeout 90s "$PY" -B research/apfs_pageout/container_check.py --artifact-root "$P" --run-root runs/apfs-container
"$PY" -B research/apfs_pageout/container_readable_check.py
```

`container_readable_check.py` reads the accepted saved output and compiles
only the new semantic model; it executes none of the earlier cases.
`field_writers.py`, `descriptor_probe.py` and `disassemble_target.py` are
read-only raw-image aids. The former helper was renamed from `inspect.py`
to avoid shadowing Python's standard-library module.
