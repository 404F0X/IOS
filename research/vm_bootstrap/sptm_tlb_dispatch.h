#ifndef VM_SPTM_TLB_DISPATCH_H
#define VM_SPTM_TLB_DISPATCH_H
#include "macho_query.h"
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_tlb_dispatch_state;
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word metadata,frame_kind,format,opcode,operand,emitted;
 unsigned status,returned;
} sptm_tlb_dispatch_result;
/* Actual86C4C metadata-based TLBI/SYS selector. Action20 requests the bound
 * instruction at PC with X9 as operand. Unknown action stops before issue;
 * a successful issue does not imply completion of outstanding accesses. */
int vm_sptm_tlb_dispatch_state_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,const sptm_tlb_dispatch_state*,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_tlb_dispatch_result*,sptm_tlb_dispatch_state*);
#endif
