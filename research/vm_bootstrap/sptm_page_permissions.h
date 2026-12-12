#ifndef VM_SPTM_PAGE_PERMISSIONS_H
#define VM_SPTM_PAGE_PERMISSIONS_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word leaf_slot,old_pte,new_pte;
 unsigned status,returned;
} sptm_page_permissions_result;
int vm_sptm_page_permissions_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_page_permissions_result*);
#endif
