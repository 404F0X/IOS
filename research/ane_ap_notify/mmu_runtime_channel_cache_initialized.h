#ifndef ANE_RUNTIME_CHANNEL_CACHE_INITIALIZED_H
#define ANE_RUNTIME_CHANNEL_CACHE_INITIALIZED_H
#include "mmu_runtime_channel_cache_state.h"
#include "mmu_runtime_channel_initialized.h"
typedef struct {
    channel_cache_state_result cache,maintenance;
    channel_published_initialized_result initialized;
    mapper_word value,stop,missing,width,daif,reads,writes,actions,maintenance_calls;
    unsigned status,returned,cache_completed,initialized_entered;
} channel_cache_initialized_result;
/* Ordered explicit software ABIs: real cache producer, actual alignment,
 * three pools, callbacks, host/objects. All stages share this initial Bus.
 *959AC/A53B8 pending calls execute actual cache-maintenance algorithms. */
int runtime_channel_cache_initialized_reference(const mapper_bus *,mapper_word environment,
    const mapper_word callback_registers[8],mapper_word consumer_entry,
    const mapper_word consumer_registers[31],mapper_word consumer_sp,
    mapper_word consumer_return,mapper_word daif,unsigned profile,
    service_table_invoke_fn,void *,channel_cache_initialized_result *);
#endif
