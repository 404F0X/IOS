#ifndef ANE_MMU_RUNTIME_CHANNEL_OBJECTS_H
#define ANE_MMU_RUNTIME_CHANNEL_OBJECTS_H
#include "mmu_runtime_channel_ipc.h"
/* Actual32C7C name formatter and6BE0->6AAC/11840 constructor prefix.
 * Uses the calling Bus's heap/registry/pools; unsupported helpers retain ABI. */
int runtime_channel_objects_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,mapper_word caller_return,
    mapper_word daif,unsigned profile,service_table_invoke_fn,void *,
    channel_ipc_result *);
#endif
