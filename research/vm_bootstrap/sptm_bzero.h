#ifndef VM_SPTM_BZERO_H
#define VM_SPTM_BZERO_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 unsigned status,returned;
} sptm_bzero_result;
/* Action10: DC ZVA operand address. Callback failure with output2 denotes
 * a missing64B backing write; output0 retains the unknown CPU action.
 * Profile8 additionally requests action17 at6B9E0 and action18 at the actual
 * RETAB path, operand LR and *out initially SP, returning signed LR/branch. */
int vm_sptm_bzero_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_bzero_result*);
int vm_sptm_bzero_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_bzero_result*);
#endif
