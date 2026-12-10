# NEW_RECONSTRUCTION root mount and pageout

The historical vfs-root-alloc EROFS checkpoint is missing. This is a new
experiment, sourced from retained early-vm-cram-state plus original
root_alloc.py explicit vfstable/devname/ops and post-allocation contracts.
It is not a restored EROFS continuation. The ancestor's old ERANGE vnode,
freed UPL and paused VM/wakeup Frames remain identified as that old branch.

Hypothesis: actual81a21fc entry still reaches the absent mount_zone, while
the real post-allocation body initializes newly supplied zero mount storage
and naturally publishes MNT_RDONLY. The new mount's own fields/queues/PAC
must be target outputs. Its true allocation and MAC-label completion remain
separate pending states; no success result or pending Frame is supplied.

New explicit addresses: vfstable140000, devname141000, ops142000,
zero mount144000 sizea20, root stack370000..380000. Source values are exactly
the old root_alloc.py entry contract (apfs, flags00200080, root_device).
The mount address changes to avoid the existing108000 ancestor object.

Only newly reconstructed target behavior is compared. Each segment compares
the complete Frame, RAM/image overlay, defined bytes and ordered read/write
beats against original words; old root/pageout suites are not invoked.

The new post-allocation mount publishes flags204081, the three initialized
queue heads, lock/default-I/O fields, and then waits at MAC-zone4 allocation
8089564 (preemption4). This exact pending constructor Frame is saved with
every descendant. Full-entry mount allocation stops8027628 at stats+1c;
the supplied storage ABI begins81a222c and does not supply that allocation.

An independent helper call runs insmntque on the same mount and a fresh
finite vnode ABI. The vnode addressb0000 is rebound from the original
io_fixture live-reference contract (use1/io2/mutex22000000) and pageout
VREG/UBC/vector inputs. The target publishes its mount PAC pointer, queue
links and mount reference1. The target vnode-private/mount-private setters
then bind the retained APFS finite fsnode/volume inputs to these new objects.
The old vnode/request lifecycle remains in the ancestor archive.

The new enclosing caller registers/stack follow vm_upl_lifetime/check.py.
Its first actual lock operation encounters the ancestor's held swap mutex.
The old pending waitq call stays paused: an explicitly separate owner-unlock
API fork invokes public lck_mtx_unlock802c9d8, whose MRS/ctid load/CASL writes
owner0. The new request consumes that actual same-Bus released state. The
first diagnostic entered internal slow802ca00 without its thread/data
arguments and stopped802ca18; that checkpoint remains separate. The public
entry produces those arguments itself (lock_mtx.c:1234/1258).

At80b762c the new request requires CNTVCTSS_EL0. Its explicit counter ABI
is the existing io_caller_check.py:io_fixture value100000 and Arch step24.
With that input, real swap/UPL code produces bitmap2→6, used1→2, io0→1,
vnode iocount2→3, slot→cseg75000, and UPL50000 ref1. The swap mutex is0.
The next strict stop808d708 tries to free work-cache allocationc4000 using
zoneab65a40. Slab metadata atfffffdf08abf1090 is absent in this retained
allocator domain. No free success, new EROFS result or rollback is supplied.

P/runs/vfs-root-new-reconstruction/checks.json records2365 newly executed
instructions (including the7-instruction incomplete internal-ABI diagnostic).
Raw ARM and translated execution match complete Frame, RAM/overlay,
definedness and ordered read/write beats on every new segment. Independent
readable C matches all persistent memory and ordered write bytes for the
new mount initializer, same-mount association and public owner unlock;
readable-checks.json consumes saved effects without reexecuting raw code.
The final continuation is NEW-clocked-request-through-UPL-acquisition.json.gz;
NEW-inherited-owner-lock-input and NEW-real-public-owner-unlock-API preserve
the before/after owner fork. The historical EROFS checkpoint remains missing.
