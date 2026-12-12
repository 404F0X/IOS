# Actual vnode-to-mount association on a PC-aware Bus

`vnode_mount_associate.c` implements the target21G93 `insmntque81A03E8`
ordinary/new queue insertion using the existing `mapper_bus` and public
`vnode_mount_associate.h` ABI. The payload supplies every PC, offset, access
width and atomic word. The source concept is XNU10063.141.1
`bsd/vfs/vfs_subr.c:2041`.

The new-association path reads `vnode+D8`, executes the explicit PAuth profile
at81A0444 and publishes the requested mount at81A0448. It reads TPIDR_EL1
at81A0458, increments this thread's preemption count, and acquires the mount
mutex with the actual CASA at81A0474. `mount+7C` bit4 selects ordinary
`mount+40` or new `mount+60`. Empty and populated queues use the original
TAILQ writes. The function increments `vnode+B4`, publishes vnode flagbit14,
and increments `mount+10`. The failed fast unlock CAS at81A0660 enters the
existing `vm_page_release_unlock_reference`802CA00 body, passing the actual
lock `mount+18`, thread, observed CAS value, and caller return address.

Removal executes the actual old-mount authentication, flag clearing, lock,
count decrement, queue search/unlink and unlock. It preserves the real tail
call at81A0578 to `vnode_drop819E1B4` as a pending dependency. Queue corruption,
already-associated flags, an already-linked vnode and hold-count overflow
build the original escaped stack arguments and stop at panic872D078.
Contention stops at lock-slow802BD98. Wakeups retain8047C54. No callee success
is supplied by this module or its checker.

Profile bits are1=serialized LSE,2=PAuth inactive identity pointers,
4=opaque caller return. Native PAuth is unsupported and stops at its actual
operation before publication. The oracle uses the existing
`vnode_pageout_bus_check.raw` per-word Unicorn MAX/CPU3 PAuth-inactive runner.

The checker exposes:

- `bind(k) -> (words, decoded, source_receipt)` for81A03E8 and802CA00.
- `Result`, the ctypes structure matching the public header.
- `bind_lib(lib)` to assign the ctypes function signature.
- `stage_abi(c, mount) -> copied_input`, declaring only helper stack backing
  and registers; it supplies no mount/queue state. The helper takes no stack
  arguments. Normally stack is `[B+17600000,B+17602000)`, SP=`B+17601F00`.
  When the requested mount occupies that range, it uses
  `[09700000,09704000)`, SP=`09703F00`. The returned `associate_stack` records
  its range. The root integration may directly supply its own stack.

Associate-frame bytes `[SP-70,SP-30)` are public because panic variadic
arguments escape there. All those bytes, all vnode/mount/queue/thread/CPU
bytes, ordered Bus accesses with actual PCs and widths, architecture events,
exact strict tuples, defined pending callee arguments and actual caller
returns are compared. Remaining helper and existing vnode helper stack bytes
are private.

The experiment is written before any target execution. Every target output
is saved before C compilation/execution. Artifacts are in
`../../vfs-vnode-mount-associate/`: `experiment.json`, `source.json`,
`inputs.json.gz`, per-case `*-target.json.gz`, and `C/checks.json` plus
per-case C/difference files.

Validation:15 new cases,886 actual retired target words. Ordinary/new empty
and populated queues return; NULL request returns; missing thread/mount/queue,
contention, four panic cases, removal's real drop callee, and disabled LSE
match exact boundaries. GCC `-std=c11 -O2 -Wall -Wextra -Werror` passes.
Three additional C-only checks verify native signing/authentication and opaque-return denial before public writes; see `C/profile-rejections.json`. Existing passed scopes execute zero original words.

Run in the project's WSL venv:

```text
python -u -B research/vm_upl_lifetime/vnode_mount_associate_check.py
```

Native mount/vnode allocation, PAuth keys, lock contention, panic, vnode_drop
and wakeup services remain dependencies. The independent empty mount queues
in this check are a declared software ABI; production integration consumes
the mount initialization producer's real output instead.

