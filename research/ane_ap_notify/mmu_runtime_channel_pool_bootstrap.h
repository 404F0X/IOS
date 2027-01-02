#ifndef ANE_MMU_RUNTIME_CHANNEL_POOL_BOOTSTRAP_H
#define ANE_MMU_RUNTIME_CHANNEL_POOL_BOOTSTRAP_H
#include "mmu_runtime_environment_pools.h"
typedef struct {
    service_table_call pending;
    mapper_word value,environment,semaphore_pool,signal_pool;
    mapper_word stop,missing,width,daif,reads,writes,actions,allocations;
    unsigned status,returned;
} channel_pool_bootstrap_result;
/* Actual ordered caller1DC8C..1DCE0. Both global pool pointers are produced
 * by real constructors using the supplied Bus's registry and heaps. */
int runtime_channel_pool_bootstrap_reference(const mapper_bus *,mapper_word environment,
    mapper_word return_pc,mapper_word daif,unsigned profile,
    service_table_invoke_fn,void *,channel_pool_bootstrap_result *);
typedef struct {
    channel_pool_bootstrap_result pools;
    mapper_word resource_pool,heap_resource,tree_resource;
} channel_all_pools_bootstrap_result;
/* Actual1DC84 BL1DEDC -> real ResourcePool/33098 hooks ->1DC8C ->1DCE0. */
int runtime_channel_all_pools_bootstrap_reference(const mapper_bus *,mapper_word environment,
    mapper_word return_pc,mapper_word daif,unsigned profile,
    service_table_invoke_fn,void *,channel_all_pools_bootstrap_result *);
#endif
