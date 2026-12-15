#ifndef APFS_EMPTY_VNODE_H
#define APFS_EMPTY_VNODE_H
#include "apfs_release.h"

/* 21G93 A708DF4 -> vnode_create_empty -> vnode_create_internal.
 * Profile 7 uses the project's serialized, inactive-PAuth function ABI.
 * The result slot is the outer caller's SP+38. The ordinary under-capacity
 * path executes vfs_context_current, takes/releases vnode_list_mtx and
 * takes a stocked zone slot with flags 0x8004, derives v_id from the
 * timer, and publishes a VBAD vnode at A708E00. At capacity, ordinary
 * candidates are unlinked and checked again under the vnode lock.
 * Deferral on an empty waitq stops before assert_wait_timeout, and
 * local cleanup dispatches the live VNOP_FSYNC vector as a pending call.
 * Frames below SP are private except the deferred flag, first-deferral
 * time and the argument record handed to the file system.
 * X0..X30 are input registers at A708DF4. Only actual success sets returned.
 */
int apfs_empty_vnode_reference(const mapper_bus *,const mapper_word x[31],
    mapper_word sp,unsigned profile,apfs_release_result *);
/* 819E554, locked last-I/O-reference path entered from 81A1B88 with
 * W1=0. Completes the caller's drop and unlock before A742CBC. */
int apfs_empty_put_reference(const mapper_bus *,const mapper_word x[31],
    unsigned profile,apfs_release_result *);
/* Same locked call for vnode_put on a mounted file. The supplied return
 * address is the link register of the outer caller before 81A1B24. */
int apfs_vnode_put_locked_reference(const mapper_bus *,const mapper_word x[31],
    mapper_word caller_return,unsigned profile,apfs_release_result *);
#endif
