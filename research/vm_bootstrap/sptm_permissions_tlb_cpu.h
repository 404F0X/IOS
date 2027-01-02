#ifndef VM_SPTM_PERMISSIONS_TLB_CPU_H
#define VM_SPTM_PERMISSIONS_TLB_CPU_H
#include "sptm_permissions_tlb.h"
typedef sptm_permissions_tlb_result sptm_permissions_tlb_cpu_result;
/* Same recipient writer->real dispatcher->87840 post-call epilogue.
 * Actions20/11/18 remain strict unless supplied by the live CPU provider.
 * stage3 is the real epilogue; stage4 means authenticated caller return. */
int vm_sptm_permissions_tlb_cpu_state_at_reference(const mapper_bus*,mapper_word,
 mapper_word,const sptm_permissions_tlb_state*,mapper_word,unsigned,
 service_table_invoke_fn,void*,sptm_permissions_tlb_cpu_result*,
 sptm_permissions_tlb_state*);
#endif
