#ifndef ANE_CHANNEL_TASK_PUBLISH_H
#define ANE_CHANNEL_TASK_PUBLISH_H
#include "mmu_runtime_environment_pools.h"
/* Actual38644 caller continuation; registers and sp are the retained factory
 * return Frame. value is the produced thread; resource is the original
 * TaskPool record. profile1 is the explicit serialized single-PE ABI.
 * Real scheduling/clock/IRQ dependencies stop with committed effects kept. */
int runtime_channel_task_publish_reference(const mapper_bus *,
    const mapper_word registers[31],mapper_word sp,mapper_word daif,
    unsigned profile,service_table_invoke_fn,void *,environment_pool_result *);
#endif
