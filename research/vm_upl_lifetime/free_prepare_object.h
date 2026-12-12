#ifndef VM_UPL_FREE_PREPARE_OBJECT_H
#define VM_UPL_FREE_PREPARE_OBJECT_H
#include "page_remove.h"

typedef struct {
 vm_page_remove_result remove;
 service_table_call pending;
 mapper_word stop,missing,width,reads,writes,actions,page,preserved_ppn;
 unsigned status,returned,removed,initialized,private_to_fictitious;
} vm_page_free_prepare_object_result;
/* Target 810A8EC(page,remove_from_hash). Object lock is held by the caller.
 * Queue preparation and physical free-list insertion are separate callees.
 * Profile1 is the existing serialized single-PE software atomic ABI. */
int vm_page_free_prepare_object_reference(const mapper_bus*,mapper_word page,
 mapper_word remove_from_hash,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,vm_page_free_prepare_object_result*);
#endif
