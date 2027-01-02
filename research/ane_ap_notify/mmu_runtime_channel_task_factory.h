#ifndef ANE_MMU_RUNTIME_CHANNEL_TASK_FACTORY_H
#define ANE_MMU_RUNTIME_CHANNEL_TASK_FACTORY_H
#include "mmu_runtime_environment_pools.h"
typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,daif,reads,writes,actions,allocations;
    mapper_word pool,index,record,stack,stack_size,callee_sp;
    unsigned status,returned;
} channel_task_factory_result;
/* Actual38268 priority/stack-unit wrapper and383A0 TaskPool allocation.
 * The current Bus supplies real pool queues, records, heaps and CPU state.
 * sp is the real incoming function-ABI SP;38618..3863C option arrays escape
 * to9B224 and are written at their actual addresses. Other private scratch
 * is represented locally. Serialized single PE profile1 is mandatory.
 * Known pool dequeue/aligned heap/string algorithms execute directly.
 * Unresolved option-aware9B224 and later callees retain exact pending ABI;
 * no allocator, clock, scheduler or callback success is supplied.
 */
int runtime_channel_task_factory_reference(const mapper_bus *,mapper_word entry,
    const mapper_word arguments[8],mapper_word sp,mapper_word caller_return,
    mapper_word daif,unsigned execution_profile,service_table_invoke_fn,
    void *,channel_task_factory_result *);
#endif
