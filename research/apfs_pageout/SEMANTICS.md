# Target semantics and word correspondence

All addresses below have prefix `fffffe000`; offsets and bit masks are
hexadecimal unless explicitly written as bit numbers. `target.asm` contains
the original four bytes beside each instruction. No public APFS source is
substituted for these target decisions. Ghidra MCP was unavailable during
this increment; all new bodies were decoded from the retained kernelcache.

## Entry, filesystem identity and gates (`a74492c..a744b1c`)

The operation receives a 64-byte `vnop_pageout_args`: descriptor+0,
vnode+8, UPL+10, UPL-offset u32+18, file-offset+20, length+28,
flags u32+30 and context+38. It preserves its caller frame and allocates
180 bytes. The target obtains `vnode_mount(vp)`, then
`vfs_fsprivate(mount)`, then `vnode_fsnode(vp)` through three actual XNU
accessors; mount identity is authenticated with DA diversity d6ef.

It snapshots node+98 flags and obtains optional tracing object from
volume+2170 -> object+208 -> authenticated vtable slot+b8. The callback
uses discriminator514f and argument1. The exercised profile has no tracer.

`volume+354 !=0` or node+98 mask`c00000000000` returns errno30.
A vnode matching volume+3e0 returns0. Node flags bit39 returns1;
node+69 bit3 returns45; node+98 bit37 reaches actual diagnostics.
The recycling check executes vnode mutex acquisition and release. With a
recycling vnode and no UPL (or without flag2), it samples node flags under
node+a0 and follows the bit3 cleanup route if set.

Node+6a bit3 invokes the volume gate and a protected APFS helper before
continuing. The ordinary, existing-UPL path tests `vnode_isswap`; when false,
it skips the volume-wide gate and inode+180 shared lock. The other path
calls `a79c710` (owner-aware shared gate at volume+2020), `a79c508`
(optional gate at volume+2278), and acquires inode+180 if its owner190 is
not `current_thread`. These are genuine target lock bodies; no successful
lock result is synthesized.

## Size, UPL and cluster dispatch (`a744b1c..a744c40`)

Both ordinary branches take node+a0 shared. Node+98 bit4 releases it and
sets errno22. A vnode equal to volume+810 computes size from the volume
container/superblock geometry. Other vnodes use `a73cf88`:

1. Find type8 xfield using descriptor count+148 and descriptor/data pointers
   +150/+158. Descriptor sizes are accumulated after alignment to8. Only a
   type8 record of exactly28 bytes is accepted (28 hex =40 decimal).
2. If there is an associated vnode or a type8 stream, query type5 via
   `a816bc0`; select that u64 if successful, otherwise the type8 size.
3. If node+9e bit2 is set on the no-vnode path, use cached node+e0 size.
   Otherwise no stream produces zero. Normal size is stored to node+e0;
   values with bits above54 set take a diagnostic path.

The operation queries type8 once more (the no-UPL branch can substitute
its +8 size), releases node+a0 and reads the call flags. For an existing
UPL it calls actual `cluster_pageout` at818ddc8:

```c
cluster_pageout(vp, upl, upl_offset_u32, file_offset,
                size_u32, filesize, flags_u32);
```

The checked ABI is `b0000,50000,0,80000,4000,100000,0`.
Zero errno accounts the argument length as written; nonzero errno accounts
zero and follows the shared post-I/O cleanup. No result is injected.

## No-UPL dirty-run loop (`a744bf4..a744f78`)

The complete target operation includes this branch; it is not exercised by
the current continuation. It selects UPL flags02000020/04000020 based on
input flag10, rejects wrapped/empty ranges, and obtains UPLs for at most
04000000 bytes per chunk via the actual UBC UPL creator84b021c. It scans
page-info backwards with `upl_valid_page` to trim absent tail pages.
Policy helpers `a7e4fcc` and `a73cec0` decide whether the chunk can proceed;
a denied chunk aborts the UPL and records errno1.

Forward scanning distinguishes absent pages, valid clean pages and dirty
runs. Clean pages are committed with84b03dc. Consecutive dirty pages are
coalesced and sent to818ddc8 with a relative UPL offset, advancing file
offset, actual run length, saved size and original flags with bit1 cleared.
The first error is retained. Errno6 consults the volume helpera7766ec;
other failures reach target diagnostic logging. Counters retain the number
of attempted runs and written bytes. A chunk with no attempted runs logs
and aborts through84af634. Successful chunks advance until the requested
end, otherwise post-I/O cleanup runs with the retained error.

## Cleanup and persistent accounting (`a744f80..a7451a0`)

The recycling bit3 route creates a UPL when necessary, aborts the requested
range with flags18, and returns0. A sampled node flag bit42 additionally
calls the volume helper and clears the bit under node+a0 exclusive.

Normal post-I/O handling checks `vnode_isswap(node->vnode)`. With no error
and no swap vnode it takes node+a0 exclusive, adds completed bytes to type8
stream+18 using actual LDADD, adjusts mode flags when authorized through
the supplied context, and runs the target dirty/metadata helpers as required.
It then sets node+98 bit28 and releases the exclusive lock. Error/other
paths update stream accounting under shared lock only when bytes completed.
The no-valid-page route aborts the chunk and returns0.

If the earlier broad-lock path was taken, the inode+180 lock is released
unless its recorded owner is the current thread, then optional volume lock
and volume+2020 are released through their real owner-aware helpers.
A completed-byte count and node+9d bit2 can trigger the final volume helper.
The operation restores all saved registers/SP and executes RETAB using its
signed caller context. Every instruction in these tails is mapped from the
original target, including the final errno22 and abort/errno1 labels.

## New executed successor and next input

The staged run takes the existing-UPL route. `cluster_pageout`818ddc8
calls818ddf0; that wrapper validates alignment and EOF and passes the
request to the whole818df98 cluster I/O body. Its first VNOP uses descriptor
ab31030; the actual registration output supplies its ordinal and operation
pointer. Later `VNOP_BLOCKMAP` uses descriptorab317e8 and dispatches to
APFSa739908 through authenticated vector dispatch307a.

APFSa739954..968 reads volume+380 and volume+d0. For zero override380 it
selects `[volume+d0]+c8`, then dereferences the selected superblock pointer
before reading block geometry at+4f4. The current volume has only undergone
object zero and lock initialization, so volume+d0 remains zero and the
strict read stops at addressc8, PCa739968. This is the next required
container/superblock producer, not a completed disk write.

The unchanged VM snapshot has no vnode-to-mount association at all, so its
continuous run stops earlier at81cff50. The staged bindings and decoded
inode xfield are explicit inputs described inREADME.md; no live filesystem
provenance is assigned to them.

## Container producer correction and source binding

The a739968 dereference is `*(volume->d0+c8)`: its result is a device object
with a queried blocksize at4f4. The earlier phrase "container/superblock"
was an unresolved association; the newly executed a76d300 constructor
resolves it exactly. Raw NXSB is container+38/c0, while device is+c8.
The request unit at+140 is512; +144 is filesystem-blocksize/request-unit=8;
+148 is filesystem-blocksize/4096=1; +14c is its trailing-zero count.
These fields are generated from the target-initialized NXSB and explicit
constructor request, not prefilled geometry outputs.

The complete a76d540 initializer writes NXSB magic4253584e at raw+20,
request blocksize at+24, UUID and request counts/template fields, then
returns through its actual UUID-copy/null-check callees. This is a header
initializer, not a disk write or complete APFS formatting operation.

The device-property source is a6fa738..a6fa778: it copies request vnode,
chooses default table7f64ff0 when no custom provider is supplied, authenticates
its first callback with307a and stores the returned W0 to device+4f4/+4f0.
The default callbacka6fa598 creates a VFS context, prepares command40046418
and output storage, then calls actual VNOP_IOCTL wrapper81d3100. It contains
its own error-log/default512 path; that path has not been taken. Execution
currently stops during the preceding context allocation, before any ioctl
result or field4f4 publication.

## Context cache-hit continuation (`802760c..81d31cc`)

The public `vfs_context_create` allocates `KT_VFS_CONTEXT` with
WAITOK/ZERO/NOFAIL, obtains current context for NULL input, copies both
pointer fields and references a valid credential. Target81d0c30..c90
implements this exact path; its initial flags are8004.

Target80275fc loads site zone/stats and checks per-CPU stats+1c before
8088eb0's cache hit. That fast path adds element size16 to stats+0,
decrements cache+4, clears the selected magazine slot, balances its
preemption entry/exit and checks the returned clean element. The existing
accepted code performs all these operations in the new run.

Target81d31b4..31c8 then writes descriptor/vnode/command/data/flags/context
into its actual request block; instruction81d31cc first needs the backing
vnode operation table. The explicit device handle21c000 has no declared
operation table, so this is the concrete driver-input boundary. The
APFS get-blocksize caller is still waiting on this ioctl; its fallback512
and its success store to device+4f4 have not executed.

## specfs vector, bdevvp and block-device switch

The target's built-in descriptor listab30740 contains six descriptors;
its third entry7a68690 is `{&spec_vnodeop_p=ab8d1d0, entries=7a68440}`.
Real8198188 allocates six504-byte vectors using8085140's permanent arena,
publishes each vector pointer, assigns enabled descriptor ordinals, then
fills empty slots from vnop_default. The spec ioctl pair resolves to
81dfc80. Those pointers are target chained-fixup data, authenticated by
the already declared software-PAC profile.

Full vnode_create81a350c consumes bdevvp's original0x58-byte fsparam
request: type3, name706221f, no mount/parent/fsnode/name-cache entry,
actual spec_vnodeop_p, requested dev_t01000000, flags3. Its own
allocator, lock/queue setup and integrated checkalias path allocate and
publish specinfo27c000 using typed site7ad8c20. The specinfo pointer at
vnode78 uses DA diversity026e and address discrimination; dev_t is at
specinfo18. The no-alias case enters the real64-bucket spec hash. The
bdevvp segment additionally produces flag20, tag0 and reference count1
before the pending fsync/invalidate/open tail.

IOStorageFamily's constructor at a15ff20..ff40 passes original block
switch tableadf5e10 to bdevsw_add857c328. The new run executes that actual
public registration routine with explicit requested major1, producing
bdevsw[1] atab3bbb0. Its ioctl memberab3bbc8 is the495f-authenticated
a15f35c callback. This is a requested registration, not an observation of
a mounted device's assigned major.

The saved VNOP_IOCTL uses the produced vnode/vector; spec_ioctl obtains
the process, authenticates specinfo, selects VBLK, extracts dev_t major,
indexes bdevsw with stride38, and dispatches the real callback with
`(01000000,40046418,30fd8,0,2a0000)`. The driver reads adf6068 and then
needs registry+8 at a15f384. Its real registry is absent, so blocksize4f4
and the extent/blockmap successor remain unproduced.

## Empty-registry failure consumer

`a15fec8..a15fef4` calls IOMallocType with target descriptor7e9f508,
clears the allocated table pointer and count, then stores that registry
member into its globals object. With caller X0=&adf6068 this is exactly
the member read by the block ioctl's a15f380. Registry count0 selects
`a15f420: W20=9`; the actual driver epilogue, spec_ioctl and VNOP_IOCTL
return9 to APFSa6fa5dc. No ioctl output byte changes.

The earlier partial device wrapper omitted its optional owner+8, first
needed by this error branch. The new case gives a real clean free element
to descriptor7f6b0b0's allocator and executes a6fa650's actual allocation,
568-byte accounting and request prefix before resuming the saved driver.
This replaces that partial staged object with produced wrapper state;
it introduces no disk extent or media identity.

APFS chooses its no-owner diagnostic at a6fa610, calls the real diagnostic
wrapper/kernel printf, then executes a6fa62c..630 to write512 into its
local output. The logging implementation performs real msgbuf writes and
the existing unconfigured-video branch returns through812e9d0. This
fallback is APFS error-handling behavior; the physical driver still
returned9. The subsequent actual vfs_context_rele→kfree_type stops at
808d708 on missing context slab metadataa0900. Therefore the query's
caller storea6fa778 todevice4f4 remains pending, as do blockmap and UPL
completion. No UPL cleanup result is asserted.

## Context free and the no-allocated-stream error continuation

The next case supplies finite allocator metadata for the same earlier
zone103/cache244000/stats248000 allocation: page240000 has zone103 membership
ata0900; zone reciprocal1/offset0 and arena upper bound250000 validate the
page-aligned16B element; cache+10 points to a clean8-slot free magazine2f0000.
These are allocator input resources, not an injected free return.
The target kfree_type clears the16B element, and808838c validates membership,
increments stats+8 by16, appends240000 to the free magazine and balances
thread preemption. vfs_context_rele returns through the real saved frames.
Provider a6fa63c loads its local512; a6fa778/77c publish both device sector
fields4f4/4f0 as512.

The complete VNOP_BLOCKMAP operation is a739908..a73a8cc. For the retained
ordinary vnode, its real geometry reads now succeed. It locks node+a0,
finds type8 stream10d000, and compares request offset80000 with stream+8=0
at a739eb8..ec0. The branch a739ef0 produces ERANGE34, unlocks the node and
returns through VNOP_BLOCKMAP to cluster_io at818e4bc. This failure requires
no extent/media lookup. Existing XNU/APFS error consumers execute their
UPL abort/deallocation and vnode cleanup; the UPL header50000 becomes zero
and vnode iocount becomes3. vm_swapfile_io reaches RETAB8500cc4 with errno34.
Its retained caller PAC identity at modifier33f90 is the new profile boundary.

The readable C oracle independently implements the typed16B free/cache
algorithm, fallback publication, descriptor scan and stream-bound decision.
Only existing kernel locks and the subsequent target error consumer are
invoked as real services. Target/original and independent persistent-state
comparisons pass in `runs/apfs-context-free/checks.json`.

## Preserved caller identity and real swap-slot rollback

The8500cc4 saved return token is recoverable from the original acquisition
STP archive:8500be4 wrote token5fc62d534a4ce47b to33f88. At SP33f90, the real
80b7738 BL supplies LR80b773c and8500bd0 PACIBSP produces exactly that token.
The recovery executes these two target instructions, asserts equality with
the archived store, then restores the retained error Frame. The earlier
33fa0 caller rebind is not used by this return.

RETAB returns errno34 to vm_swap_put, whose error tail80b7768..7794 tailcalls
vm_swap_put_finish80b77ac with `(b1000,55020,34,1)`. Actual vnode_put drops
iocount to2; the finish body drops swapfile+48 I/O count to0. Error handling
calls vm_swap_free with the encoded offset200080000. With retained trim=0,
the function finds swapfile index1, divides its low offset80000 by chunk40000
to select slot2, clears its bitmap/CSEG entry and decrements both used counts.
The existing reclaim threshold0 makes the reclaim condition true, so it
calls thread_wakeup_prim8047c54 for eventab5b274 before releasing the mutex.

The unmodified static pointer79d3a60 requires the same original chained-rebase
normalization as earlier anonymous raw-page shadows. Its actual table is
ac165f0 with count1. Wakeup hashes the event to that waitq and8082c24 reads
valid byte+5=0;8082d14 calls panic wrapper873166c, whose original body calls
panic872d078. This is the missing waitq-bootstrap boundary, with rollback
already persisted and swap-data mutexab9a2d0 still owned by02345678.

The independent C oracle decodes the caller BL and implements finish/free
using XNU10063.141.1 `vm_compressor_backing_store.c`1847..1969 as its algorithm
baseline and target field offsets. Real vnode_put and wakeup run on its own
Bus; persistent state and the panic-entry boundary match original execution.

## Actual global-waitq startup producer

Public XNU10063.141.1 waitq.c370..372 defines the zero startup placeholder,
the global pointer to it, and count1. Lines626..670 define the real bootstrap:
parse optional wqsize, round to a power-of-two queue count, kmem-allocate the
table, initialize every WQT_QUEUE, initialize the select-conflict queue, and
number per-CPU select setids. Target8731374..8731514 is that full producer;
startup authenticated pointerac70a30 references its entry. Target8731444
publishes the actual allocation result, and873146c..1474 performs each
queue's inline initialization from original literal700da58 and lock144.

The new finite input is a firmware bootargs object at300000 with
`wqsize=48` at its target command-line offset6c, referenced by7ad5568.
PE_parse_boot_argn870136c and its actual numeric parser produce48. Bootstrap
then stores count2 to79d3a68 and requests rounded allocation4000 from
kmem_alloc_guard80c8148 with flags100103/tag11. No queue is supplied.

The real kmem path calls8110e08 and vm_page_grab_options810c2f0. The latter
finds per-CPU listab481a0=0 and free countaba0fa4=0, releases its real page
mutex and calls vm_page_wait at810c440. Execution stops at810eba4 awaiting
physical-page resources. Allocation has not returned; the old global table
pointer and its zero valid byte remain. The prior wakeup is saved separately
and is not resumed while this bootstrap producer is pending.

The independent C oracle parses the supplied positive wqsize, computes the
power-of-two count and allocation size, and invokes the real kmem allocator
on its independent Bus. Its state and page-wait boundary match original
execution in `runs/apfs-waitq-init/checks.json`.
