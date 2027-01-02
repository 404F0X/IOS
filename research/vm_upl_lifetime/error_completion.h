#ifndef VM_UPL_ERROR_COMPLETION_H
#define VM_UPL_ERROR_COMPLETION_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,reads,writes;
    mapper_word upl,context,error,offset,size,policy;
    unsigned status,completed;
} upl_error_completion_result;
/* Target cluster_iodone interior818F780..818F8B4: commit/abort policy,
 * completion error publication, and real-buffer error/residual forwarding.
 * Caller X19/X21/X23/X24/X25/X28 and SP+40/+50 belong to this Bus.
 * completed means the original818F8B4 epilogue boundary, not function return.
 * Unknown VM/buffer callees retain their actual call arguments and prior
 * writes; invoke must execute a real implementation on this same Bus.
 * Serialized RAM/interior ABI, no native register/PAC/DMA completion claim. */
int upl_error_completion_reference(const mapper_bus *,const mapper_word registers[31],
    mapper_word sp,service_table_invoke_fn,void *,upl_error_completion_result *);
#endif
