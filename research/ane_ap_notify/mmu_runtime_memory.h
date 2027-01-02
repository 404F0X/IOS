#ifndef ANE_MMU_RUNTIME_MEMORY_H
#define ANE_MMU_RUNTIME_MEMORY_H
#include "mmu_runtime_device_mapper.h"

typedef struct {
    mapper_word value,stop,missing,width,reads,writes,actions;
    unsigned status,returned;
} runtime_memory_result;
/* Original935B4 memset ABI. All writes and DC ZVA operations belong to the
 * caller's Bus; missing inputs retain earlier committed effects. */
int runtime_memory_fill(const mapper_bus *,mapper_word destination,
    mapper_word byte,mapper_word length,mapper_word return_pc,
    runtime_memory_result *);
#endif
