#ifndef VM_SPTM_PAGE_PERMISSIONS_H
#define VM_SPTM_PAGE_PERMISSIONS_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word leaf_slot,old_pte,new_pte;
 unsigned status,returned;
} sptm_page_permissions_result;
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_page_permissions_state;
int vm_sptm_page_permissions_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_page_permissions_result*);
int vm_sptm_page_permissions_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_page_permissions_result*);
int vm_sptm_page_permissions_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_page_permissions_result*,sptm_page_permissions_state*);
#endif
