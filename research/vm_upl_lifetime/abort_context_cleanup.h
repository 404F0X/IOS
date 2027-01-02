#ifndef VM_UPL_ABORT_CONTEXT_CLEANUP_H
#define VM_UPL_ABORT_CONTEXT_CLEANUP_H
#include "abort_context.h"
#include "abort_return.h"
#include "object_lock.h"
#include "abort_page_setup.h"
#include "collapse_cleanup.h"
typedef struct {
 upl_abort_context_result context;
 upl_object_lock_result lock;
 upl_abort_page_setup_result setup;
 upl_collapse_cleanup_result finish;
 upl_abort_return_result early;
 mapper_word reads,writes,actions,value,stop,missing,width,object_lock_calls;
 unsigned status,returned,early_entered,page_setup_entered,finish_entered;
} upl_abort_context_cleanup_result;
/* Same Bus: true context/UPL-lock writer -> actual object locking and page
 * setup -> abort/collapse/object unlock/UPL cleanup; or early cleanup. The
 * postallocator outcome/current-thread/VM inputs retain their explicit ABI
 * provenance. No allocator, lock, page lookup or release result is supplied. */
int upl_abort_context_cleanup_reference(const mapper_bus*,const mapper_word registers[31],
 mapper_word sp,unsigned profile,service_table_invoke_fn,void*,upl_abort_context_cleanup_result*);
#endif
