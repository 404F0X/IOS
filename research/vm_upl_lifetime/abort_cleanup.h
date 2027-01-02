#ifndef VM_UPL_ABORT_CLEANUP_H
#define VM_UPL_ABORT_CLEANUP_H
#include "object_unlock.h"
#include "abort_return.h"
typedef struct {
 upl_abort_object_unlock_result objects;
 upl_abort_return_result finish;
 mapper_word reads,writes,actions;
 unsigned finish_entered;
} upl_abort_cleanup_result;
/* Composes occupancy/activity -> actual object unlock(s) -> actual UPL
 * mutex/context/return on this Bus. Values for the continuation are taken
 * from the caller algorithm's own outputs and already-issued read, not a
 * saved target Frame/RAM. Its profile is the explicit serialized ABI. */
int upl_abort_cleanup_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,unsigned profile,
 service_table_invoke_fn,void*,upl_abort_cleanup_result*);
#endif
