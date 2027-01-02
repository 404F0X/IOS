#ifndef VM_UPL_FREE_PREPARE_QUEUES_H
#define VM_UPL_FREE_PREPARE_QUEUES_H
#include "page_lookup.h"
typedef struct {
 service_table_call pending;
 mapper_word stop,missing,width,reads,writes,actions,page,object,next,previous;
 mapper_word queue,state,special;
 unsigned status,returned,unqueued,special_removed;
} vm_page_free_prepare_queues_result;
/* Entries810A688(page),81088DC(page,remove_special),8109FB8(page).
 * All queue inventories and immutable jump-table bytes are Bus inputs.
 * Profile1 explicitly serializes target atomic accounting operations. */
int vm_page_free_prepare_queues_reference(const mapper_bus*,mapper_word entry,
 mapper_word page,mapper_word arg1,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,vm_page_free_prepare_queues_result*);
#endif
