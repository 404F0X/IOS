# Target vnode_pageout Bus frontend

`vnode_pageout_bus.c` binds target21G93 `[84FBD4C,84FC60C)` to the current
`mapper_bus`. The public algorithm source is XNU10063.141.1
`bsd/vm/vnode_pager.c:vnode_pageout` (line299 onward), also retained in the
older normalized `pageout_readable.c`. This frontend uses target widths,
offsets and PCs, not the normalized model's host vnode/UPL structs.

API: `vfs_vnode_pageout_bus_reference(bus,x31,incoming_sp,caller_return,
profile,invoke,opaque,result)`. X0..X6 are vnode, UPL, UPL offset, file offset,
size, flags and errorp. `result.sp` is incoming_sp-0x100. This is a function
ABI for persistent state and escaped arguments, not a full Native Frame.
Private callee-save stack copies and PAC return scaffolding are excluded.
All actual VNOP records and abort/commit output words remain on this Bus at
their real stack addresses. `pending` provides the real callsite, target,
argument mask and return PC. Calls that have not returned preserve their
preceding writes; the frontend does not install allocator/FS/UPL results.

Explicit profile bits: 1 serialized LSE, 2 pointer authentication inactive,
4 opaque caller return. Profile7 matches the explicitly chosen software
Unicorn MAX/CPU3 pauth_inactive/opaque_return function ABI. These are declared
software inputs; no native CPU/key/BTI state is inferred. Without the relevant
bit the operation stops at its original PAC/CAS instruction. Authenticated
pointer mode remains strict; no PAC token is stripped or silently re-signed.
BTI enforcement and real external-callee execution belong to the invoking
executor, which must not return fabricated filesystem success.

The first call8090AF4 uses the shared `vfs_vnode_reference` context validator.
Entry84FBD9C..84FBDE0 then performs the actual inline getalways: TPIDR,
thread token/preemption, CASA of vnode+8, iocount+64 increment, CASL unlock and
real slow unlock when necessary. Calling81A50D4 getwithref here would add
different hit/sample writes, so that method is not substituted. All final
paths call the existing81A8F78 put_from_pager algorithm.

Main paths:

- Size<=0 returns pager2/error22 after real put. Missing/invalid UBC also
  runs80FFD54(flags28), reads its actual empty output and calls80F96A8 when
  required, before put/errorp.
- Flags bit3 clear: trace gateABA4430, complete40B VNOP_PAGEOUT record at
  frameSP+58, descriptorAB316E8 signed slot lookup in vnode+D0, BLRAA84FBE68.
  A real zero return proceeds to81AD4D0; all other callee results are strict
  unless the invocation actually executes the linked implementation.
- Supplied UPL: UPL+40 (or inline+90) pageinfo, reverse nonpresent trim,
  vnode/UBC size test, physical/dirty-bit runs, exact VNOP84FC464 record and
  first-error accumulation. Clean/deleted paths expose the real
  VNOP_OFFTOBLK (descriptorAB317A8), buf invalidation81887CC, optional NFS
  callbackAB82298, commit80FE5B0 and abort80FFD54 boundaries.
- NULL UPL: mount/vtable authenticated fields select V2 VNOP or actual
 84AF4FC create-UPL call. No UPL or pageinfo is manufactured.

Build with `vnode_reference.c`, `page_release.c` and its existing
dependencies `delayed_queue.c` and `delayed_work.c`. The same-Bus checker also
links `abort_range.c` and `error_completion.c` for the genuine abort entry.
Older R26/R77 assets and previous pageout/constructor cases are not execution
inputs here.

## Executed paths

`vnode_pageout_bus_check.py` has saved five new original-word cases in
`Q/vfs-vnode-pageout/`. Independent C agrees with their complete applicable
RAM, ordered memory accesses, MRS events and returns/strict boundaries:

| Case | Original words | Result |
| --- | ---: | --- |
| Invalid size | 289 | returns pager2/error22; IO count2→1 |
| Invalid UBC with NOCOMMIT | 292 | returns pager2/error22; IO count2→1 |
| Invalid UBC with abort | 140 | enters real80FFD54; missing limitAB35440 at80FFDEC |
| Default pager | 132 | complete VNOP record; missing operation ordinalAB316E8 at84FBE58 |
| File pager, two dirty pages | 206 | real trim/dirty-run and8000-byte VNOP record; missing ordinal at84FC454 |

Total1,059 new original instructions. Each case compares19,837 nonprivate
bytes, including the escaped64-byte VNOP/abort-output stack region. The
returning paths restore vnode lock, holds and thread preemption to zero;
the pending paths retain IO count2 until their actual callee completes.
No successful callee service is supplied. Unexecuted frontend branches
remain implemented paths awaiting their own actual inputs.

Inputs explicitly declare software live vnode/thread/thread_ro/UPL backing
and inactive-PAuth CPU3. The original pageout caller/R77 registration output
has not been recovered. `source.json` binds current target words and
`thread-ro-geometry-source.json` records the actual zone3 declaration.
The kernel operation-registration producer is the next predecessor to run
on this same initial Bus before retrying the ordinal-dependent paths.
