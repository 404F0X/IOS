#ifndef VM_UPL_PAGE_LIFECYCLE_H
#define VM_UPL_PAGE_LIFECYCLE_H
#include "page_insert.h"
#include "abort_pages.h"
#include "object_unlock.h"
typedef struct {
 upl_object_lock_result lock;
 vm_page_insert_result insert[2];
 upl_object_unlock_result unlock;
 upl_abort_pages_result abort;
 vm_page_lookup_result lookup[2];
 service_table_call pending;
 mapper_word reads,writes,actions,stop,missing,width,value,lookup_calls;
 unsigned status,returned,stage;
} vm_page_lifecycle_result;
/* Explicit same-Bus component-call sequence. The caller supplies virgin page,
 * empty object/hash, thread and UPL postallocator ABI, never completed pages.
 * Each lock/insert/unlock/UPL method executes its actual implementation. */
int vm_page_lifecycle_reference(const mapper_bus*,const mapper_word insert[2][31],
 mapper_word insert_sp,const mapper_word upl[31],mapper_word upl_sp,
 mapper_word method_return,unsigned profile,service_table_invoke_fn,void*,
 vm_page_lifecycle_result*);
/* Same sequence with the actual post-lock UPL-creation activity-retain
 * slice80F9D18..24 before unlock. UPL allocation remains caller ABI. */
int vm_page_lifecycle_creation_reference(const mapper_bus*,const mapper_word insert[2][31],
 mapper_word insert_sp,const mapper_word upl[31],mapper_word upl_sp,
 mapper_word method_return,unsigned profile,service_table_invoke_fn,void*,
 vm_page_lifecycle_result*);
#endif
