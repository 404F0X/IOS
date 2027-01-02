#ifndef VM_SPTM_PERMISSIONS_TLB_H
#define VM_SPTM_PERMISSIONS_TLB_H
#include "sptm_page_permissions.h"
#include "sptm_tlb_dispatch.h"
typedef sptm_tlb_dispatch_state sptm_permissions_tlb_state;
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,stage,callee_joined;
 unsigned status,returned;
 sptm_page_permissions_result writer;
 sptm_tlb_dispatch_result dispatch;
} sptm_permissions_tlb_result;
/* Actual877A8 ->8783C ->86C4C on one live Bus. Unknown DSB action11 stays
 * strict. Joining consumes the writer's actual pending state and executes
 * the dispatcher, with no successful callee service or87840 return claim. */
int vm_sptm_permissions_tlb_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const sptm_permissions_tlb_state*,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_permissions_tlb_result*,
 sptm_permissions_tlb_state*);
#endif
