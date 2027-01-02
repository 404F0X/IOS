/* Last vnode_put after the saved block-device open rejection.
 *
 * Reuse its sibling's lock/context helpers and input ABI. The queue gate
 * is the exact XNU VONLIST test on v_freelist.tqe_prev. A link value of
 * zero takes the early return just like any value other than 0xdeadb.
 */
#include "apfs_nx_vnode_open_internal.h"

enum {
    V_FREELIST_PREV = 0x18,
    T_MUTEX_DEFERRED = 0x38,
    T_MUTEX_DEFERRED_FLAGS = 0x514,
    VL_MARKTERM = 0x20,
    VL_NEEDINACTIVE = 0x80,
    VBLK = 3,
    OFF_VNODE_LIST = 0xdeadb,
    PUT_RETURNED = 1,
    PUT_DEALLOC_LEVEL_MISSING,
    PUT_LIST_INSERTION,
};

static int vnode_lock_convert(const struct memory_bus *bus,
    const struct vnode_open_reference *in)
{
    uint64_t token, owner, depth, deferred, flags;
    READ(in->vnode + V_LOCK, 8, owner);
    READ(in->thread + T_MUTEX_TOKEN, 4, token);
    REQUIRE(owner == (token | SPIN_OWNER_BITS));
    WRITE(in->vnode + V_LOCK, 4, token);
    READ(in->thread + T_PREEMPTION, 4, depth);
    REQUIRE(depth > 1);
    WRITE(in->thread + T_PREEMPTION, 4, depth - 1);

    /* lck_mtx_convert_spin finishes the pending turnstile update. */
    READ(in->thread + T_MUTEX_DEFERRED, 8, deferred);
    READ(in->thread + T_MUTEX_DEFERRED_FLAGS, 1, flags);
    REQUIRE(!deferred && !flags);
    WRITE(in->thread + T_MUTEX_DEFERRED, 8, 0);
    WRITE(in->thread + T_MUTEX_DEFERRED_FLAGS, 1, 0);
    return 1;
}

int apfs_nx_open_put_reference(const struct vnode_open_reference *in,
    read_memory read, write_memory write, void *context)
{
    const struct memory_bus storage = {read, write, context};
    const struct memory_bus *bus = &storage;
    const uint64_t vp = in->vnode;
    uint64_t type, hold, io, use, writes, flags, prev, level, token, owner;

    REQUIRE(in->d_open_result == 16 && in->vn_open_result == -1);
    READ(vp + V_TYPE, 2, type);
    READ(vp + V_WRITECOUNT, 4, writes);
    REQUIRE(type == VBLK && !writes);
    REQUIRE(vnode_lock_spin(bus, in));
    READ(vp + V_HOLDCOUNT, 4, hold);
    REQUIRE(!hold);
    WRITE(vp + V_HOLDCOUNT, 4, hold + 1);

    REQUIRE(vfs_context_current(bus, in->thread));
    READ(vp + V_IOCOUNT, 4, io);
    READ(vp + V_USECOUNT, 4, use);
    REQUIRE(io == 1 && !use);
    READ(vp + V_LFLAG, 2, flags);
    REQUIRE(!(flags & (VL_NEEDINACTIVE | VL_DEAD)));
    WRITE(vp + V_LFLAG, 2, flags & ~VL_NEEDINACTIVE);

    REQUIRE(vnode_lock_convert(bus, in));
    READ(vp + V_LFLAG, 2, flags);
    REQUIRE(!(flags & (VL_MARKTERM | VL_TERMINATE | VL_DRAIN | VL_SUSPENDED)));
    READ(vp + V_IOCOUNT, 4, io);
    REQUIRE(io == 1);
    WRITE(vp + V_IOCOUNT, 4, io - 1);
    READ(vp + V_LFLAG, 2, flags);
    REQUIRE(!(flags & (VL_DRAIN | VL_SUSPENDED)));

    READ(vp + V_FREELIST_PREV, 8, prev);
    if (prev == OFF_VNODE_LIST)
        return PUT_LIST_INSERTION;

    READ(vp + V_HOLDCOUNT, 4, hold);
    REQUIRE(hold == 1);
    WRITE(vp + V_HOLDCOUNT, 4, hold - 1);
    if (!read_word(bus, K(0xabed448), 4, &level))
        return PUT_DEALLOC_LEVEL_MISSING;
    if (level) {
        READ(vp + V_FLAG + 3, 1, flags);
        REQUIRE(!(flags & 1)); /* VCANDEALLOC */
    }

    READ(in->thread + T_MUTEX_TOKEN, 4, token);
    READ(vp + V_LOCK, 4, owner);
    REQUIRE(owner == token);
    WRITE(vp + V_LOCK, 4, 0);
    return PUT_RETURNED;
}
