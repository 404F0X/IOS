#ifndef APFS_FSNODE_INITIALIZE_H
#define APFS_FSNODE_INITIALIZE_H
#include "vnode_reference.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,calls,sp,fsnode,flags;
 unsigned status,returned,reached_boundary;
} apfs_fsnode_initialize_result;
/* Actual A708E00 preallocation read and A708E0C..A708EEC postallocation
 * interior. PRE consumes the allocation service's returned pointer on
 * success. With no service it reports the pending 8088EB0 call. POST
 * accepts caller-owned raw 0x1A8 storage in X0.
 * Globals/lock groups remain explicit prior dependencies on the same Bus.
 * For hash locks, 802D294 reaches the typed allocation view. 802D2BC
 * consumes raw X0 storage and saved X19 group, X20 attributes. X30
 * carries the outer return PC in this post-allocation C interface.
 * profile1 serializes LSE;2 declares PAuth inactive;4 opaque caller returns.
 * The end boundary is not completed vnode/inode creation. */
int apfs_fsnode_initialize_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,unsigned profile,
 service_table_invoke_fn,void*,apfs_fsnode_initialize_result*);
#endif
