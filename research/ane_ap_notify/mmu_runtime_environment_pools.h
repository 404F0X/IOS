#ifndef ANE_MMU_RUNTIME_ENVIRONMENT_POOLS_H
#define ANE_MMU_RUNTIME_ENVIRONMENT_POOLS_H
#include "mmu_runtime_object_registry.h"
enum { ENVIRONMENT_POOL_SERIALIZED_SINGLE_PE=1 };
typedef struct {
    service_table_call pending;
    mapper_word value,resource,stop,missing,width,daif,reads,writes,actions,allocations;
    unsigned status,returned;
} environment_pool_result;
/* Actual constructors and34A70. Nonstack function ABI: all allocation,
 * registry, ring storage and synchronization state belongs to this Bus. */
int runtime_environment_pool_reference(const mapper_bus *,mapper_word entry,
    const mapper_word arguments[4],mapper_word return_pc,mapper_word daif,
    unsigned execution_profile,service_table_invoke_fn,void *,environment_pool_result *);
/*3464C with its caller-private &output represented by a real C local.
 * value is original W0; resource is the produced output pointer. No invented
 * address or stack bytes are submitted to the Bus. */
int runtime_environment_pool_take(const mapper_bus *,mapper_word pool,
    mapper_word return_pc,mapper_word daif,unsigned execution_profile,
    service_table_invoke_fn,void *,environment_pool_result *);
#endif
