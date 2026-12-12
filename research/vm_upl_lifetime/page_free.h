#ifndef VM_UPL_PAGE_FREE_H
#define VM_UPL_PAGE_FREE_H
#include "free_prepare_queues.h"
#include "free_prepare_object.h"
#include "page_release.h"

typedef struct {
 vm_page_free_prepare_queues_result queue;
 vm_page_free_prepare_object_result object;
 vm_page_release_result unlock,release;
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,page,thread,mutex,token,physical,zone,stats;
 unsigned status,returned,stage;
} vm_page_free_result;
/* Actual810A520 vm_page_free_unlocked(page,remove_from_hash).
 * The caller holds the object's lock. Queue preparation and object removal
 * and physical release/spin-unlock execute directly. Remaining external
 * slow-lock/wakeup/typed-free callees keep their first strict boundary. */
int vm_page_free_reference(const mapper_bus*,mapper_word page,
 mapper_word remove_from_hash,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,vm_page_free_result*);
#endif
