#ifndef ANE_MMU_RUNTIME_CHANNEL_IPC_H
#define ANE_MMU_RUNTIME_CHANNEL_IPC_H
#include "mmu_runtime_environment_pools.h"
#include "mmu_runtime_memory.h"

typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,daif,reads,writes,actions,allocations;
    mapper_word mapper,mutex,resource,address_space,record,mapped_address;
    mapper_word descriptors,descriptor_count,channel_table,scratch,visited;
    unsigned status,returned;
} channel_ipc_result;
/*2C920 resource/deferred-map path,34A70/LR2C968 live continuation,5700 builder,
 * 7984 caller continuation and6CD8 channel setup prefix. This Bus owns every
 * pool/queue/mutex/registry/mapper/heap byte. Only serialized single PE is
 * supported. Unknown immediate-PTE and object-construction callees retain
 * their actual pending PC/arguments instead of receiving success. */
int runtime_channel_ipc_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,mapper_word caller_return,
    mapper_word daif,unsigned execution_profile,service_table_invoke_fn,
    void *,channel_ipc_result *);
#endif
