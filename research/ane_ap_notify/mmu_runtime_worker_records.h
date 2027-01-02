#ifndef ANE_MMU_RUNTIME_WORKER_RECORDS_H
#define ANE_MMU_RUNTIME_WORKER_RECORDS_H
#include "mmu_runtime_service_table.h"
typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,daif,reads,writes,actions;
    mapper_word records,sends,channel_failures,logs,allocations,node;
    unsigned status,returned;
} worker_records_result;
/* Actual9EC3C function ABI. All record, channel, recursive mutex, logger,
 * registry and allocator state belongs to the supplied current Bus. Ordinary
 * callee stack scratch is local C storage; no saved original stack/trace is
 * consumed. Ordered nonstack accesses retain original PCs, including CAS.
 * The current empty-channel sender/logger paths execute directly. Unknown
 * channel/transport branches stop at their first unimplemented instruction.
 * invoke uses service_table's ABI for integration; all currently supported
 * callees execute here, and the current call accepts NULL invoke/opaque.
 */
int runtime_worker_records_reference(const mapper_bus *,mapper_word receiver,
    mapper_word old_state,mapper_word new_state,mapper_word notify,
    mapper_word caller_return,mapper_word daif,service_table_invoke_fn,void *,
    worker_records_result *);
#endif
