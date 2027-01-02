#ifndef VFS_VNODE_MOUNT_ASSOCIATE_H
#define VFS_VNODE_MOUNT_ASSOCIATE_H
#include "vnode_reference.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,calls;
 mapper_word sp,vnode,mount,old_mount,queue,thread;
 unsigned status,returned;
} vfs_vnode_mount_associate_result;
/* Actual insmntque81A03E8 function ABI: x0=vnode,x1=requested mount.
 * Profile bits:1 serialized LSE,2 PAuth inactive,4 opaque caller return.
 * Mount queues/locks must already exist on this Bus. Persistent accesses and
 * architecture operations use original PCs; pending callees retain state. */
int vfs_vnode_mount_associate_reference(const mapper_bus*,const mapper_word x[31],
 mapper_word sp,mapper_word caller_return,unsigned profile,
 service_table_invoke_fn,void*,vfs_vnode_mount_associate_result*);
#endif
