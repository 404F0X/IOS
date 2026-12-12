#ifndef VM_SPTM_BOOT_ALLOCATE_H
#define VM_SPTM_BOOT_ALLOCATE_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word physical,virtual_address,last_metadata;
 unsigned status,returned;
} sptm_boot_allocate_result;
int vm_sptm_boot_allocate_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_allocate_result*);
#endif
