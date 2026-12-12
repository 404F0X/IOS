#ifndef VM_SPTM_BOOT_WORKSPACE_H
#define VM_SPTM_BOOT_WORKSPACE_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word start,end,span;
 unsigned status,returned;
} sptm_boot_workspace_result;
/* Explicit relocated image base; profile8 uses the existing ADT helper's
 * active PACIBSP/RETAB actions17/18 and the bzero action10 DC ZVA contract. */
int vm_sptm_boot_workspace_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_workspace_result*);
int vm_sptm_boot_workspace_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_workspace_result*);
#endif
