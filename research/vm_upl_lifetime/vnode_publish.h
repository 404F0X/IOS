#ifndef VFS_VNODE_PUBLISH_H
#define VFS_VNODE_PUBLISH_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"
typedef struct {
 mapper_word stop,missing,width,reads,writes,vnode,parameters,vector;
 unsigned status,reached_boundary;
} vfs_vnode_publish_result;
/* Actual vnode_create interior81A3F7C..81A3FA0: X21 is the vnode and
 * SP+60 points to caller-owned vnode_fsparam. Writes v_op/type/fsnode.
 * The operation storage may be declared raw before registration; its
 * contents must be produced on this same Bus before pageout consumes it.
 * This bounded slice does not perform complete vnode allocation/mounting. */
int vfs_vnode_publish_reference(const mapper_bus*,const mapper_word[31],
 mapper_word sp,vfs_vnode_publish_result*);
#endif
