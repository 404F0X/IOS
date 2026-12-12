# Vnode I/O-reference lifecycle

Target: M4 iPad Pro / iPadOS 17.6.1, build 21G93. Addresses below use
`K = 0xfffffe0000000000`. Public source correspondence is XNU 10063.141.1,
`bsd/vfs/vfs_subr.c:6333–6459,6632–6759`; target words determine field offsets
and access order.

`vfs_vnode_reference()` in `vnode_reference.h` implements ordinary live-vnode
`vnode_getwithref` at `K+81A50D4` and `vnode_put_from_pager` at `K+81A8F78`.
Get calls the actual `vnode_getiocount` path at `K+819DF64`. Pager-put takes
the vnode lock, increments `v_holdcount`, runs the internal put at
`K+819E554`, and drops the hold through `K+819E1B4`. Spin-owned unlock calls
the existing real `K+802CA00` implementation in `page_release.c`.

The saved same-Bus sequence starts with `v_usecount=1`, `v_iocount=1`, and
`v_holdcount=0`:

| Stage | Actual method | I/O count after return |
| --- | --- | --- |
| Get | `K+81A50D4` | 2 |
| Pager-put, retained I/O reference | `K+81A8F78` | 1 |
| Pager-put, last I/O reference | `K+81A8F78` | 0 |
| Get after last I/O reference | `K+81A50D4` | 1 |

All four calls return to their declared method caller. Final state is
`usecount=1, iocount=1, holds=0, mutex=0, preemption=0`. The original-word
sequence contains 562 retired instructions: the unchanged 113-instruction
get prefix is reused with a successful-read proof; 449 instructions are new.
Independent C matches 74 ordered reads, 30 ordered writes, 18,996 bytes of
nonprivate RAM, and architecture events. Successful callee services: zero.

## Thread-RO context and explicit input ABI

The input is an explicit software function ABI: declared vnode/thread/CPU
backing, live use/I/O counts, thread token, TPIDR_EL1, a serialized LSE
execution profile, and PAuth-inactive opaque function returns. All get/put
reference, lock, hold and preemption changes are executed by target methods.
`vn_dealloc_level` is supplied as a separately recorded cold-file declaration.

`thread+0x3E0` is `t_tro`, a separate **thread_ro**, projected to a VFS context.
It is not a uthread. `thread_ro+0` is `tro_owner` / `vc_thread`; `+8` is
`tro_cred` / `vc_ucred`. Sources: `osfmk/kern/thread.h:180–208,757`,
`thread.c:182,348–356`, and `bsd/vfs/kpi_vfs.c:1590–1597`.

The target startup record `K+AC70728` (ZALLOC=7, rank=3/FOURTH) points to
spec `K+AC15CF8`: `threads_ro`, size `0x60`, flags `0x800000`, zone ID 3.
Its callback `K+8731918` calls `zone_create_ext` at `K+808A2F8`.
`K+808A800..808A808` computes/stores `UINT32_MAX / 0x60 + 1 = 0x02AAAAAB`;
`K+808A874` publishes the pair `{alignment_magic, element_size}` at
`K+79D8838 + 3*8`, i.e. `K+79D8850` and `K+79D8854`.
See `zalloc_internal.h:177,203–213` and `zalloc.c:9511–9514,9540–9541`.

The software input declares a matching zone-3 range and metadata row, with
the owner-linked element at page offset `0x3FA0`. For a 16KiB page and 0x60-byte
elements, legal offsets are `0x40 + n*0x60`, `n=0..169`. The actual
`vfs_context_current` checks at `K+8090B24..8090B6C` consume this geometry,
metadata low ten bits equal to 3, and the owner-thread identity.

## Restore points and remaining boundaries

Results are under `Q/vfs-vnode-reference/`, where Q is the generated
`20261210` directory. `pager-input.json.gz` preserves the initial ABI;
the four numbered `*-target.json.gz` files preserve actual stages;
`pager-get-prefix-read-proof.json` records cached-prefix reuse;
`pager-checks.json` and `C-pager/checks.json` record the comparison;
`pager-checkpoint.json.gz` preserves the final Frame/RAM/architecture.

Native vnode/thread_ro allocation, zone-3 physical inventory, and filesystem
operations remain upstream dependencies. Contended-lock callees, reference
sampling/list ageing, inactive/reclaim, terminating-vnode paths, deallocation
and wakeup/policy branches retain their actual pending calls or strict PCs.
The current completed path has positive usecount throughout, including the
I/O-count transition from one to zero.
