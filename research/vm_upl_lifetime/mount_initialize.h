#ifndef VFS_MOUNT_INITIALIZE_H
#define VFS_MOUNT_INITIALIZE_H
#include "vnode_reference.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,calls;
 mapper_word sp,mount,vfstable,devname,thread;
 unsigned status,returned,reached_boundary;
} vfs_mount_initialize_result;
/* Target81A222C post-allocation interior. x/SP are the explicit interior ABI;
 * storage is raw INPUT, fields are produced by the original initialization.
 * boundary_pc=0 continues until return/strict dependency; an actual interior
 * boundary exposes a partial producer, not completed mount construction.
 * Profile bits:1 serialized LSE,2 PAuth inactive,4 opaque caller return.
 * Every persistent access carries its actual target PC. Unknown callees use
 * invoke on the same Bus; no allocator or label success is implicit. */
int vfs_mount_initialize_reference(const mapper_bus*,const mapper_word x[31],
 mapper_word sp,mapper_word caller_return,mapper_word boundary_pc,
 unsigned profile,service_table_invoke_fn,void*,vfs_mount_initialize_result*);
/* The same 802DCBC shared lock used by the mount and string table. */
int vfs_shared_lock_reference(const mapper_bus*,mapper_word lock,mapper_word sp,
 mapper_word fp,mapper_word return_pc,unsigned profile,vfs_mount_initialize_result*);
#endif
