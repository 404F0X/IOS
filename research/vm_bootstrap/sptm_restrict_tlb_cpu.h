#ifndef VM_SPTM_RESTRICT_TLB_CPU_H
#define VM_SPTM_RESTRICT_TLB_CPU_H
#include "sptm_boot_retype.h"
#include "sptm_tlb_dispatch.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,stage,restrict_returned;
 unsigned status,returned;
 sptm_boot_retype_result retype;
 sptm_tlb_dispatch_result dispatch;
} sptm_restrict_tlb_cpu_result;
int vm_sptm_restrict_tlb_cpu_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_boot_retype_state*,mapper_word,unsigned,
 service_table_invoke_fn,void*,sptm_restrict_tlb_cpu_result*,sptm_boot_retype_state*);
#endif
