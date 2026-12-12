#ifndef VM_SPTM_BOOT_ALLOCATE_H
#define VM_SPTM_BOOT_ALLOCATE_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word physical,virtual_address,last_metadata;
 unsigned status,returned;
} sptm_boot_allocate_result;
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_boot_allocate_state;
int vm_sptm_boot_allocate_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_allocate_result*);
/* Explicit image base; profile8 executes the actual PACIBSP/RETAB actions. */
int vm_sptm_boot_allocate_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_allocate_result*);
int vm_sptm_boot_allocate_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_allocate_result*,sptm_boot_allocate_state*);
#endif
