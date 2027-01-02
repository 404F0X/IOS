#ifndef VFS_MAC_LABEL_INITIALIZE_H
#define VFS_MAC_LABEL_INITIALIZE_H
#include "thread_ro_initialize.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,calls;
 mapper_word sp,owner,setup,label,source,zone,stats,flags;
 unsigned status,returned;
} vfs_mac_label_initialize_result;
/* Target8707C90 mac_labelzone_alloc_for_owner; entry808DE5C exposes its real
 * zalloc_ro wrapper, and8707CD8 is the separately declared owned-label
 * postallocation interior. No successful allocator return is supplied.
 * The owned template is public Bus memory; protected update reuses the
 * actual stack-source validator and preserves its libsptm dependency.
 * Profile7 explicitly selects inactive PAuth/opaque returns/serial execution.
 * Function-ABI model: private spills are excluded, escaped template is not. */
int vfs_mac_label_initialize_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,vfs_mac_label_initialize_result*);
#endif
