#ifndef VNODE_WAKEUP_H
#define VNODE_WAKEUP_H
#include "apfs_release.h"

/* thread_wakeup_prim(event, FALSE, THREAD_AWAKENED), serialized profile 7.
 * Stop on unsupported wait-queue states and retain the first missing access. */
int vnode_wakeup_reference(const mapper_bus *, mapper_word event,
    mapper_word return_pc, apfs_release_result *);
#endif
