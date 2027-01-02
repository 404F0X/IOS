#ifndef VM_SPTM_BOOT_DESCRIPTOR_H
#define VM_SPTM_BOOT_DESCRIPTOR_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word descriptor,count;
 unsigned status,returned;
} sptm_boot_descriptor_result;
int vm_sptm_boot_descriptor_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_descriptor_result*);
int vm_sptm_boot_descriptor_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_descriptor_result*);
#endif
