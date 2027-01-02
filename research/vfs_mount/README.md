# Vnode / mount association

Target `21G101` kernel function `insmntque` is `kernel+81a03e8..81a07fc`
(261 words). Its actual `vnode_create_internal` caller is `81a46b0..81a46cc`.
The matching public source is
[XNU 10063.141.1 vfs_subr.c:2041](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L2041).
The local archive is `runs/vm-upl-lifetime/xnu-10063.141.1.tar.gz`;
extracted source and target disassembly are in ignored `runs/vfs-mount-association`.
The target identifies as XNU10063.142.1; its original words define behavior.

## Implementation and state

`association.py` calls the complete target function on the retained Frame/Bus.
The function body and its mutex/vnode helpers were already present in the
accepted R77/APFS map. `build.py` binds their exact original words and retains
that executable coverage: **zero new instruction addresses** are needed.
The new work is its callable entry, produced cross-object state, readable C
and connection to the APFS consumer.

Actual target effects on a formerly unmounted vnode are:

* `81a0444 PACDA` signs the supplied mount using the real field-address
  modifier with discriminator `d6ef`; `81a0448` stores it at vnode+d8.
* The mount spin-held mutex increments thread preemption3→4, then returns3.
* Normal mounts insert into `mount+40`; `MNT_LITER` selects `mount+60`.
  The target publishes both queue links and the vnode's `+20/+28` links.
* `vnode+58` gains `VNAMED_MOUNT` bit14, vnode hold count `+b4` becomes1,
  and mount reference count `+10` becomes1.
* Removing that same vnode reverses list membership and references. The
  function retains the authenticated **vnode+d8 pointer** on this removal
  return; its caller owns the later replacement. A zero list reference is
  therefore distinct from a cleared mount pointer.

`association.c` independently expresses list/refcount/tag behavior and the
exercised uncontended spin-mutex effects. It preserves preceding writes when
it stops at unsupported contention/AST/diagnostic continuations. It uses an
explicit pointer sign/auth callback. These cases retain the VM module's
**SoftwarePAC identity ABI**; its tags are not an implementation of M4 PAC.

Function entry inputs are the existing finite mount storage and valid empty
queue headers. The full mount allocator and disk mount remain upstream work.
The [root-mount continuation](root_alloc.md) now executes the actual default-IO,
lock, queue-header and vfstable producers under an explicit post-allocation ABI,
then connects that same mount to pageout and its EROFS/swap rollback path. `initial()` obtains the unmounted vnode from the
original VM snapshot, rather than supplying a successful association.

## Producer to APFS consumer

`integration_check.py` forks the existing finite filesystem profile before its
old manual mount association. It restores the original VM vnode bytes, removes
that old mount tag, and uses a separate64KiB function-call stack. Actual
`81a3f7c..81a3fa0` republishes vector/type/fsnode, then actual `insmntque`
produces the authenticated mount association and references.

The saved APFS pageout Frame consumes those same objects and reaches its real
`a739968` container/resource boundary. Its mount pointer comes from the actual
`81a0448` store. Mount/volume/fsnode allocation and decoded inode xfields remain
the declared finite filesystem inputs. The original strict VM snapshot is
retained separately; a complete mounted filesystem has not been produced.

## New results

* `checks.json`: four new original-word comparisons: ordinary/iterating list
  insertion and same-object removal, including full GPR/SIMD/PC/SP/NZCV,
  declared RAM, image overlay and ordered data beats.
* `readable-checks.json`: readable C compares all persistent regions/overlay
  and ordered persistent write bytes for those four saved cases. Only exact
  target compiler save bytes are excluded; target execution is not repeated.
* `integration-checks.json`: three new producer/consumer comparisons for
  private-state publication, mount association and APFS pageout consumption.
* `filesystem-produced-association.json` and
  `filesystem-produced-link-pageout.json` retain the shared state.

All results are under `runs/vfs-mount-association`. No prior VM/APFS suite is
executed by these commands:

```sh
PY=/home/researcher/apple-research/.venv/bin/python
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
OUT=runs/vfs-mount-association
$PY -B research/vfs_mount/build.py --artifact-root "$P" --run-root "$OUT"
$PY -B research/vfs_mount/check.py --artifact-root "$P" --run-root "$OUT"
$PY -B research/vfs_mount/readable_check.py --artifact-root "$P" --run-root "$OUT"
$PY -B research/vfs_mount/integration_check.py --artifact-root "$P" --run-root "$OUT"
```
