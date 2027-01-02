# Mount writers and vnode membership to APFS pageout

`vnode_pageout_mounted_check.py` composes these actual target21G93 stages on
one initially declared Bus:

1. `81983A8`: derive operation ordinals from the original declarations.
2. `81D0408`: fill and publish the six APFS operation vectors.
3. `81A222C..81A2370`: initialize raw mount storage, locks, queues and fields.
4. `81A03E8`: associate the vnode through the actual `insmntque` body.
5. `81A3F7C..81A3FA0`: publish operation vector, VREG type and fsnode pointer.
6. `84FBD4C`: execute vnode_pageout, directly continuing into APFS `A74492C`.

The C composition recomputes all producers on this recipient Bus. The pageout
callback invokes `apfs_pageout_entry_reference` with the actual escaped VNOP
record, caller return and caller SP. It supplies no filesystem success result.
The original CPU executes the pageout-to-APFS call continuously.

The root mount producer is a bounded postallocation interior. The full
constructor has not returned; its MAC label call at81A2380 remains unresolved.
Mount initialization, association and publication use explicitly independent
function ABIs. This composition does not claim original caller continuity,
native allocation or a complete mounted filesystem. Raw zero allocation
storage, the vfstable carrier and the vnode_fsparam are explicit inputs.
In particular, mount+8F8 still contains its raw zero input, and vnode+E0 is
actually published as NULL from the supplied parameter record. They are not
completed volume/inode objects. The checkpoint records the composition seam
and the source of the mount fields actually consumed downstream.

## Result

`Q/vfs-vnode-pageout-mounted/checks.json` reports
`PASS_REAL_MOUNT_WRITERS_THROUGH_APFS_INODE_DEPENDENCY`:

- 7,327 composed original instructions;269 newly executed for this composition.
- 7,058 producer instructions reused with identical CPU ABI and complete
  ordered-read proofs; mount TPIDR actions are also checked unchanged.
- 3,096 ordered applicable accesses and33,101 applicable RAM bytes match C.
- vnode+D8 and mount+40 point to the actual vnode/mount pair; mount vnode count
  and vnode hold count are1; vnode I/O count is2; preemption is0.
- Real execution passes vnode_mount and vfs_fsprivate, then stops at
  `A744978`, reading NULL fsnode+98, width8.

The escaped VNOP record, publisher parameter slot and association panic
argument area are public in the comparison. Callee-save/PAC stack scaffolding
is private under the declared function ABI. Profile7 is serialized LSE,
PAuth-inactive and opaque return; native PAuth is unresolved.

```
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_upl_lifetime/vnode_pageout_mounted_check.py
```

`--compare-only` uses the saved original/C outputs, without executing either.
The expanded association argument-area comparison used this mode; no guest or
C execution was repeated. Original outputs are retained before C comparison.

## Real next producers

Static target evidence is in `Q/apfs-volume-producer-source/`:

- Main APFS mount `A77FF48` allocates a22E8-byte volume at
  `A781024 -> 85ECCDC -> 8027108`, using typed view7F6D4B0. It separately
  allocates volume+380 backing and obtains a container throughA71C278.
- `A7811A8 -> vfs_setfsprivate81CFF58` publishes the volume to mount+8F8.
- VREG creation `A708C8C` calls vnode_create_empty81A9138, obtains fsnode
  storage through zone handleAE14D20, and initializes it atA708E0C..A708EEC.
- `A709054` constructs vnode_fsparam and calls vnode_initialize81A9158;
  `A709690` publishes the reverse fsnode+20 link. Its source inode and xfield
  state remain prerequisites.
- The main mount root inode is type3/DIR. It is a separate object from the
  VREG used in this pageout composition.

Native typed/zone inventory, the container/source inode and label allocation
must be produced before claiming those full creation paths complete.
