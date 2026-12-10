# APFS pageout continuation

The complete registered APFS pageout operation at `fffffe000a74492c` now
executes original-word translations. The finite staged filesystem case reaches
`cluster_pageout -> cluster_pageout_ext -> cluster_io -> VNOP_BLOCKMAP ->
APFS a739908`, then stops at `a739968` on the absent container/superblock
resource. No filesystem operation result is supplied.

The strict continuation of the accepted VM snapshot still has no mount:
`vnode_mount` returns zero and `vfs_fsprivate` faults at `81cff50`, reading
`0x8f8`. This result and the staged construction are separate checks.

The [vnode/mount association component](../vfs_mount/README.md) now replaces
the staged profile's manually supplied authenticated association with actual
insmntque publication, queue membership and references, then resumes APFS
pageout. Full mount allocation remains upstream of that component.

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

## VFS context allocation and actual DKIOCGETBLOCKSIZE ABI

The next contiguous segment is implemented by `context_build.py`,
`context_check.py` and `context_readable.c`. It resumes
`runs/apfs-container/continued-container-state.json`; the accepted mapped
machine code is reused directly. No earlier checks execute.

The stopped typed-zone site is `7ad98e0` (`KT_VFS_CONTEXT`, element size16).
Its missing per-CPU stats pointer is resolved with an explicit finite pool:
one clean16-byte free element at240000, CPU0 zone103 metadata, a cache,
stats and one-slot allocation magazine. Site and zone/cache links are
explicit input projections of initialized allocator resources; their global
bootstrap is not claimed. The saved allocator Frame had already loaded
zero pointers, so only the read-only site/CPU calculation at802760c..7624 is
replayed. No register is patched to a successful allocation result.

The actual accepted allocator pops that slot, changes magazine count1→0,
clears the slot, records16 allocated bytes and checks the zeroed element.
`vfs_context_create` then executes `vfs_context_current`, validates the
retained RO context, and copies its16 bytes into240000. The resulting
context contains thread60000 and credential0; the null-credential path
needs no new credential reference. Preemption count returns to its entry
value.

APFS default get-blocksize then passes this produced context to the actual
`VNOP_IOCTL` wrapper81d3100. The wrapper executes its context policy check
and constructs the complete48-byte request at30f60:

| Field | Actual value |
| --- | --- |
| descriptor | fffffe000ab313e8 |
| backing-device vnode | 21c000 |
| command | 40046418 (`DKIOCGETBLOCKSIZE`) |
| output address | 30fd8 |
| flags / padding | 0 / 0 |
| produced VFS context | 240000 |

Execution stops at **81d31cc**, reading the backing device vnode's unknown
operation vector at **21c0d0**. Device+4f4 remains undefined. Actual device
identity and its operation vector are now required before the ioctl can
return and blockmap can resume. No ioctl response, blocksize publication,
device driver selection or extent is supplied by the host.

One new targeted check compares the continuation against original words,
including GPR/SIMD/PC/SP/NZCV, memory/image overlay, ordered beats and
undefined-byte sets. Its independently structured, compiled C oracle
reproduces the allocator cache/stat/slot changes, context copy, thread,
UPL/device state and complete ioctl request; its result sentinel survives
the same unavailable-vector boundary. Outputs are
`runs/apfs-context/{checks.json,context-ioctl-state.json}`. The checkpoint
retains Frame, backing bytes, PAC, architecture and undefined bytes.

The existing XNU10063.141.1 archive supplies the public algorithm:
`bsd/vfs/kpi_vfs.c:1531` (`vfs_context_create`) and `:3933` (`VNOP_IOCTL`),
plus the already accepted allocator implementation. `context_source.py`
extracts these local source files into the run's `public/` and records their
archive members/definition lines. Target142.1 layouts and decisions remain
bound to the original machine code.

```sh
"$PY" -B research/apfs_pageout/context_build.py --artifact-root "$P" --run-root runs/apfs-context
timeout 90s "$PY" -B research/apfs_pageout/context_check.py --artifact-root "$P" --run-root runs/apfs-context
"$PY" -B research/apfs_pageout/context_source.py
```

## Backing block vnode and real driver dispatch

`runs/apfs-spec-device/spec-device-state.json` continues the saved
`apfs-context/context-ioctl-state.json` with the actual missing vnode producer.
The new targeted check has four connected segments:

| Segment | Target entry / endpoint | Produced state |
| --- | --- | --- |
| Built-in vector initialization | 8198188 / return | Six vectors via actual permanent allocator8085140; spec vector2603f0 published atab8d1d0 |
| bdevvp construction/reference | 81a2d44 / 81a2e58 | Full vnode_create81a350c allocates21c000, publishes vector/type/fsnode, authenticates specinfo27c000, sets dev_t01000000; bdevvp sets VBDEVVP/VT_NON and references it |
| Driver registration request | 857c328 / return | Actual bdevsw_add copies target IOStorageFamily tableadf5e10 into requested major1; ioctl callbacka15f35c |
| Saved DKIOCGETBLOCKSIZE | 81d31cc / a15f384 | Genuine VNOP_IOCTL → spec_ioctl81dfc80 → authenticated495f dispatch to IOMediaBSDClient block ioctl |

The finite inputs are one clean16KiB permanent arena, one vnode256B,
one specinfo80B, cache/stats/site bindings, bounded vnode capacity/empty
queues, and an existing process identity2a0000 with ordinary byte45a=0.
Major1/minor0 and registration of the original IOStorageFamily table are
explicit requests. A live device's assigned major/minor has no snapshot.
The bdevvp segment stops after construction/reference; its following
fsync/invalidate/open operations remain pending.

The driver executes through its first minor-registry lookup and stops at
**a15f384**, missing address**8**: original global**adf6068** is zero.
The next input is the real IOMediaBSDClient minor/device registry. Device4f4
remains undefined, and the saved APFS blockmap is waiting for an ioctl result.

`spec_check.py` compares this new path's original words against native C:
GPR/SIMD/PC/SP/NZCV, all backing bytes/image overlays, ordered beats and
undefined sets match. Unicorn lacks STLURB/FEAT_LRCPC2; the local original
runner keeps exact word08200019 at802f590 and executes its one-byte release
store through the strict ordered Bus. The compiled `spec_readable.c`
independently constructs vectors, the bdevvp request and specfs/driver
routing; its documented kernel services execute real retained allocators,
vnode_create/vnode_ref, bdevsw_add and process lookup. All persistent state,
driver callback and its five arguments match. Existing checks are reused.

```sh
"$PY" -B research/apfs_pageout/spec_build.py --artifact-root "$P" --run-root runs/apfs-spec-device
timeout 90s "$PY" -B research/apfs_pageout/spec_check.py --artifact-root "$P" --run-root runs/apfs-spec-device
```

## Empty minor registry: real EBADF and APFS cleanup boundary

`empty_registry_build.py` adds2320 original words; `empty_registry_check.py`
runs one new case from `runs/apfs-spec-device/spec-device-state.json`.
The existing successful checks are reused. Original-word and native C agree
on GPR/SIMD, backing bytes/image overlays, ordered reads/writes, undefined
bytes and architecture state across these four segments:

| Segment | Entry / endpoint | Actual result |
| --- | --- | --- |
| Empty minor registry | a15fec8 / a15fef8 | IOMallocType85eccdc and typed allocator8027108 consume one clean16B element2b0000; target stores null table/count0 and publishes it toadf6068 |
| Device allocation prefix | a6fa650 / a6fa774 | Actual allocation of568B wrapper204000 and request-field publication replace the earlier partial staged wrapper; optional owner+8 is allocator-zero |
| Retained ioctl return | a15f37c / a6fa5dc | Two read-only registry loads are replayed; empty count rejects minor0, returning real errno9 through specfs and VNOP_IOCTL; ioctl output stays0 |
| APFS error consumer | a6fa5dc / 808d708 | Actual diagnostic/formatting/msgbuf/console-prefix code returns; APFS writes its own fallback512 to stack30fd8, then context release reaches kfree_type's missing slab metadataa0900 |

The registry constructor slice initializes its minor-table member completely;
its following auxiliary-table, major-registration and lock construction are
outside this slice. No minor entry or IOMedia object exists. The constructor
phases use explicit internal caller ABIs before restoring the retained driver
Frame. The wrapper remains at the saved handle204000.

Finite allocator inputs are one clean16B registry element and one clean568B
wrapper element, with typed-zone/cache/stats/site projections. The latter
replaces the preceding partial wrapper input, allowing its actual allocator
and constructor to produce the previously missing zero owner field. Its
zero initial geometry is free-storage state, not a successful query result.
Three untouched chained pointers in inherited anonymous raw pages (msgbuf
bufferab35bb0 and console callbacks79d8390/79d83a0) receive the original
image-loader fixups; software-PAC settings remain the accepted profile.

The compiled `empty_registry_readable.c` independently implements allocation
cache effects, registry initialization/publication, wrapper request fields,
empty-minor errno and APFS fallback decisions. Only diagnostic servicea737ec4
and VFS context release81d0db0 reuse actual executable kernel services. All
persistent bytes, errno9, stack fallback512 and the same missing-metadata
boundary match. Full native/original comparison additionally covers the
new logging/formatting instructions; local STLURB handling extends the
existing exact-word Unicorn compatibility shim.

The saved checkpoint is `runs/apfs-empty-registry/empty-registry-state.json`;
`checks.json` records the four segments and explicit inputs. **Next boundary:
808d708 readinga0900**, the zone-page metadata for the previously allocated
context240000. APFS has not published device4f4, and blockmap/pageout/UPL
cleanup remain waiting on context release. New allocator resources were
not added at this boundary.

```sh
"$PY" -B research/apfs_pageout/empty_registry_build.py --artifact-root "$P" --run-root runs/apfs-empty-registry
timeout 90s "$PY" -B research/apfs_pageout/empty_registry_check.py --artifact-root "$P" --run-root runs/apfs-empty-registry
```

### Context release, published fallback and UPL cleanup

`context_free_check.py` resumes that accepted checkpoint at808d708. The
new finite allocator input completes the earlier context allocation's own
zone103 resources: slab entrya0900 records zone103, its existing16B element
uses reciprocal1/offset0, the bounded arena ends250000, and its existing
cache244000 receives an empty8-slot free magazine2f0000. The site, zone,
size, allocation count and stats identities are read from the accepted
allocation. Slab/arena/magazine bootstrap remains explicit input.

The actual kfree_type and zone free zero context240000, put it in the free
magazine, and account16 freed bytes. Full vfs_context_rele returns; the APFS
provider loads its already produced fallback512 and the actual caller
stores512 to device204000+4f4 and+4f0 at a6fa778..77c.

The retained blockmap Frame is then restored, replaying only the geometry
address loads at a739954. Its complete1009-word operation now executes
through its existing type8 stream: allocated size+8 is zero, so the actual
offset80000 request returns **ERANGE34**. No disk extent is needed for that
branch. Actual cluster_io/pageout/vnode_pageout error handling aborts the
UPL and frees/zeroes its160B header; vnode iocount falls4→3. The errno reaches
vm_swapfile_io's return at **8500cc4, X0=34**. RETAB stops there because the
retained software-PAC registry lacks the outstanding caller identity for
SP33f90/token5fc62d534a4ce47b.

`runs/apfs-context-free/checks.json` records one new three-segment original
word comparison (all registers/SIMD, ordered memory, definedness and
architecture state) and an independent readable C comparison. The C oracle
implements context free/publication and the stream-size ERANGE decision;
actual kernel locks and the retained XNU error consumer perform cleanup on
its independent Bus. Its persistent state equals target execution.
The saved result is `runs/apfs-context-free/context-free-pageout-state.json`.
The device constructor remains paused before its next blockcount callback;
no successful IOCTL, media or extent is supplied. Earlier checks are reused.

```sh
"$PY" -B research/apfs_pageout/context_free_build.py --artifact-root "$P" --run-root runs/apfs-context-free
timeout 90s "$PY" -B research/apfs_pageout/context_free_check.py --artifact-root "$P" --run-root runs/apfs-context-free
```

### Archived caller PAC and swap-slot rollback

`swap_error_check.py` resolves the8500cc4 return using the actual producer.
The original `runs/vm-upl-acquisition/continuous-acquisition.json` contains
the8500be4 STP write of token5fc62d534a4ce47b at33f88. Replaying only
the actual80b7738 BL and8500bd0 PACIBSP at retained SP33f90 produces that
exact token. RETAB now authenticates its real architectural return80b773c;
no token-to-guessed-PC association is supplied. The earlier pageout restore
had rebound this caller at modifier33fa0 instead of the archived33f90.

The real error tail calls vm_swap_put_finish80b77ac. Its vnode_put reduces
iocount3→2 and swapfile I/O count1→0. vm_swap_free80b78a8 locates the existing
swapfile by the encoded handle, clears allocated slot2 (bitmap6→2), clears
CSEG table slot2, and reduces file/global segment usage2→1. It then wakes
the swap reclaim eventab5b274 while holding the real swap-data mutex.

The existing anonymous raw-page shadow also covers the untouched global
waitq-table pointer79d3a60. This increment applies its original chained rebase
through StrictImage, yieldingac165f0; that loader normalization is explicit.
The actual wakeup reads waitq+5=0 and takes8082d14 to **invalid-waitq panic
entry873166c**. Global waitq initialization is the next producer boundary.
The free-now/failure counters and upper completion remain pending there;
the saved swap-data mutex is held by02345678.

The new439-word map and one two-segment original/readable check are recorded
in `runs/apfs-swap-error/checks.json`. Independent C decodes the original BL
and implements the public XNU10063.141.1 finish/immediate-free algorithm with
target offsets; real vnode_put/wakeup services reach the same panic branch
and persistent state. The saved continuation is
`runs/apfs-swap-error/swap-error-state.json`. Earlier checks are reused.

```sh
"$PY" -B research/apfs_pageout/swap_error_build.py --artifact-root "$P" --run-root runs/apfs-swap-error
timeout 90s "$PY" -B research/apfs_pageout/swap_error_check.py --artifact-root "$P" --run-root runs/apfs-swap-error
```

### Real global-waitq initializer and physical-page boundary

The oldac165f0 object corresponds to public XNU's zero startup placeholder
`g_boot_waitq`. `waitq_bootstrap` allocates a new table, publishes its pointer,
then initializes its queues; it does not make the placeholder valid.
The actual target initializer is **8731374..8731514**, referenced by startup
pointerac70a30. Its full body and boot-parser/kmem/page-grab dependencies are
mapped by `waitq_build.py` (1061 new target words).

`waitq_check.py` retains the swap-error checkpoint and its recovered caller
PAC. It invokes the real startup initializer on that Bus with an explicit
minimal firmware bootargs object300000, command line `wqsize=48` at+6c,
and the corresponding bootargs pointer7ad5568. The actual target parser
produces48; bootstrap publishes queue count2 at79d3a68 and requests16KiB
through real kmem_alloc_guard80c8148, flags100103/tag11.

Physical allocation calls8110e08→vm_page_grab_options810c2f0. Both its per-CPU
free-page listab481a0 and global free countaba0fa4 are zero, so810c440 calls
**vm_page_wait810eba4** before obtaining a page. This is the next actual
resource boundary. The pending allocator has not returned a table;
8731444 pointer publication and873146c queue initialization remain pending.
The old wakeup stays paused, with its Frame retained in the new checkpoint.

`runs/apfs-waitq-init/checks.json` records one new two-segment original-word
comparison and an independent C sizing/parser comparison that invokes the
same real allocator on another Bus. Registers/SIMD, ordered memory,
definedness/architecture and persistent oracle state match. The saved
producer is `runs/apfs-waitq-init/waitq-bootstrap-state.json`. No page,
allocation return, queue type or valid byte is supplied. Earlier checks
are reused.

```sh
"$PY" -B research/apfs_pageout/waitq_build.py --artifact-root "$P" --run-root runs/apfs-waitq-init
timeout 90s "$PY" -B research/apfs_pageout/waitq_check.py --artifact-root "$P" --run-root runs/apfs-waitq-init
```

有限物理页生产与实际SPTM查询边界见[vm_page_semantics.md](vm_page_semantics.md)：真实页初始化/释放使free count0→1，恢复page grab后1→0，下一sptm_check_inflight因shared metadata尚未初始化而诊断。

[shared_metadata_semantics.md](shared_metadata_semantics.md)接入SPTM真实导出的同域共享元数据：
真实libsptm_init发布ready1，实际root PA查询返回status0/inflight0；旧低PA页实验单列保留。

[same_domain_page_semantics.md](same_domain_page_semantics.md)进一步从真实AVAILABLE库存选出
PA8001b4000，实际页生产/获取和inflight查询已接通；随后真实ownership查询因kind0返回4，
下一工作是实际SPTM→XNU ownership交接，kmem/waitq等待该写者。

真实启动交接链已定位于[page_ownership_semantics.md](page_ownership_semantics.md)：
75cc8要求TXM修整bit14，再由75d48/884c8把AVAILABLE0→11。
当前真实前缀停在73e18的必需TXM-rx loader属性查询。

独立[AVAILABLE函数级写者与VM组件实验](available_retype_semantics.md)已由实际884c8
重分类147页0→11，flags仍17b；同域VM ownership返回0/last1并继续kmem，
下一8088ee4读取缺失vm_map-entry zone。该组件结果单列保留未满足的TXM-rx/bit14启动条件。
