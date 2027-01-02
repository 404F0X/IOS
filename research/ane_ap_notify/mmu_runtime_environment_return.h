#ifndef ANE_MMU_RUNTIME_ENVIRONMENT_RETURN_H
#define ANE_MMU_RUNTIME_ENVIRONMENT_RETURN_H
#include "mmu_runtime_thread_return.h"
#include "mmu_runtime_service_table.h"

typedef struct {
    thread_return_frame frame;
    service_table_call pending;
    uint64_t daif,missing,width,reads,writes,actions,allocations;
    uint64_t task,environment,print_lock;
    unsigned status,returned;
} environment_return_result;

/* Resume the actual escaped factory/Task/Environment stack, starting9B768.
 * Byte callbacks cover the shared live saved stack; mapper callbacks cover
 * nonstack algorithms and their current architecture. Both must share RAM.
 * The first scheduler return is full-Frame; after9DD48 the ABI promises
 * X0, SP/PC, X19..X30 and all nonstack effects, not private scratch GPRs/Q.
 * profile1 explicitly selects serialized single-PE component execution.
 */
int runtime_environment_return_reference(const thread_return_frame*,uint64_t daif,
    thread_return_read,thread_return_write,mapper_action_fn,void *byte_opaque,
    const mapper_bus*,unsigned profile,service_table_invoke_fn,void*,
    environment_return_result*);
#endif
