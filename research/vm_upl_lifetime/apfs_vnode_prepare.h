#ifndef APFS_VNODE_PREPARE_H
#define APFS_VNODE_PREPARE_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word node,source_inode,params,vtype;
 unsigned status,returned,prepared;
} apfs_vnode_prepare_result;

/* Target-bound source-inode / initialized-fsnode to vnode parameter producer.
 * The entry selects the actual target function or a documented interior ABI.
 * All runtime bytes belong to the caller's Bus; unknown callees retain their
 * precise call boundary. Profile7 is the inherited inactive-PAuth software
 * CPU ABI, not native authentication or allocation success.
 */
int apfs_vnode_prepare_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,apfs_vnode_prepare_result*);
#endif
