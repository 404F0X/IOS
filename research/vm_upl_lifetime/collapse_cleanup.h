#ifndef VM_UPL_COLLAPSE_CLEANUP_H
#define VM_UPL_COLLAPSE_CLEANUP_H
#include "abort_cleanup.h"
#include "object_collapse.h"
typedef struct {
 upl_abort_cleanup_result caller;
 upl_object_collapse_result collapse;
 mapper_word reads,writes,actions,stop,missing,width,collapse_calls;
 unsigned status;
} upl_collapse_cleanup_result;
/* Same initial Bus: page/occupancy/activity -> full vm_object_collapse ->
 * real object unlock(s) -> UPL cleanup. All missing inputs/callees stay strict.
 * The optional atomic profile is the existing explicit serial software ABI. */
int upl_collapse_cleanup_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,unsigned profile,
 service_table_invoke_fn,void*,upl_collapse_cleanup_result*);
#endif
