# Real operation writers to APFS dispatch

`vnode_pageout_registered_check.py` composes the actual ordinal writer,
APFS operation registration, vnode publication and pageout on one declared
software component Bus. Target21G93 / XNU10063.142.1~1 is the already-bound
executable counterpart for21G101. The public semantic baseline is10063.141.1.

The initial INPUT contains target image declarations decoded through the
known format8 loader contract, raw zero vector/vfstable storage, the software
vnode/thread/context and caller-owned UPL. A vnode_fsparam points to the
still-zero operation storage before any producer executes. No completed
ordinal/vector bytes are supplied. Full native allocation and vfstable_add
remain dependencies of the larger startup chain.

The actual sequence is:

1. `81983A8..8198414` computes63 enabled ordinals and pageout ordinal47.
2. `81D0408..81D0504` fills six APFS vectors from their target declarations,
   including194 explicit implementations and184 default fills.
3. `81A3F7C..81A3FA0`, implemented in `vnode_publish.c`, reads the supplied
   vnode_fsparam and actually writes vnode+D0 operation pointer, +70 VREG
   and +E0 fsnode. This nine-instruction slice is a bounded vnode_create
   interior ABI. It does not perform complete vnode allocation/mounting.
4. Full `84FBD4C` pageout validates context, acquires/releases the inline
   getalways lock and builds the real VNOP argument record. Both default
   pager and supplied two-dirty-page requests perform the original BLRAA
   into **APFS A74492C**. The actual filesystem entry is pending.

The primary operation pointer published atAE14DD8 is9300000. Its computed
pageout slot9300178 containsFFFFFE000A74492C, written by81D04B0. The vnode
publication and final dispatch consume those actually produced bytes.

## Comparison and restore

`Q/vfs-vnode-pageout-registered/checks.json` records:

| New composed input | New original instructions | Composed instructions | Ordered accesses |
| --- | ---: | ---: | ---: |
| Default pager |146|6842|2945|
| Two dirty pages |220|6916|2954|

Independent C recomputes all producers and the consumer on the recipient
Bus. It matches all29,737 applicable RAM bytes, ordered accesses, MRS
events and the actual pending callsite/target/argument0/return PC. Escaped
VNOP records and vnode_fsparam stack carriers are public comparison state.
I/O count2 and preemption0 are preserved at the pending FS boundary.

The6696 already-passed original producer instructions are reused through
complete ordered-read proofs. Initial GPR/SP/NZCV/SIMD carriers are also
checked unchanged before reuse. The recipient receives source declarations
and raw storage; it never receives a completed original-target RAM image.
The new publication/pageout suffixes execute on their recipient state.
Successful callee services and repeated old original scopes are both zero.

All inputs, stage targets, proofs, C results and per-case full pending
Frame/RAM checkpoints are retained in that directory. `source.json` binds
the exact words. `vnode_ops_initialize.md` documents the registration ABI;
`vnode_pageout_bus.md` documents the complete frontend and other tested paths.

The selected CPU profile is explicitly serialized, PAuth-inactive MAX/CPU3
with opaque caller returns. Canonical decoded fixup targets are software
loader inputs; native keys, real vnode/UPL/zone allocation and the remainder
of filesystem execution remain separate work.
