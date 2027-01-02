#ifndef VFS_VNODE_REFERENCE_H
#define VFS_VNODE_REFERENCE_H
#include "page_release.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,vnode,thread,iocount,holds;
 unsigned status,returned;
} vfs_vnode_reference_result;
/* 819E1B4 with W1=0, serialized CPU. The caller retains the interlock. */
int vfs_vnode_drop_locked(const mapper_bus *,mapper_word vnode,mapper_word return_pc,
    vfs_vnode_reference_result *);
/* Actual ordinary live-vnode getwithref/put_from_pager methods and the shared
 * vfs_context_current entry (8090AF4, value=context, vnode unused).
 * 819E1B4 uses the locked drop-and-unlock ABI with W1=1. The Bus owns
 * vnode, thread/thread_ro/type metadata and CPU state. Profile1 serializes LSE;
 * contended locks, reference sampling and inactive/reclaim keep real stops. */
int vfs_vnode_reference(const mapper_bus*,mapper_word entry,mapper_word vnode,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 vfs_vnode_reference_result*);
#endif
