#ifndef VNODE_CLEANUP_H
#define VNODE_CLEANUP_H
#include "apfs_release.h"

/* Serialized profile 7, on the same Bus as vclean. */
int vnode_invalidate_reference(const mapper_bus *, mapper_word vnode, mapper_word flags,
    mapper_word sp, mapper_word ret, apfs_release_result *);
int vnode_pager_drop_reference(const mapper_bus *, mapper_word pager,
    mapper_word sp, mapper_word ret, apfs_release_result *);
int vnode_cleanup_reference(const mapper_bus *, mapper_word entry,
    const mapper_word x[31], mapper_word sp, unsigned profile, apfs_release_result *);
int vnode_object_deallocate_reference(const mapper_bus *, mapper_word object,
    mapper_word sp, mapper_word ret, const upl_context_free_cpu *, apfs_release_result *);
#endif
