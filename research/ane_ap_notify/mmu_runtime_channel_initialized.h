#ifndef ANE_MMU_RUNTIME_CHANNEL_INITIALIZED_H
#define ANE_MMU_RUNTIME_CHANNEL_INITIALIZED_H
#include "mmu_runtime_channel_pool_bootstrap.h"
#include "mmu_runtime_channel_connected.h"
#include "mmu_runtime_channel_alignment.h"
#include "mmu_runtime_channel_callbacks.h"
typedef struct {
    channel_all_pools_bootstrap_result producer;
    channel_connected_result consumer;
    mapper_word value,stop,missing,width,daif,reads,writes,actions;
    unsigned status,returned,producer_completed,consumer_entered;
} channel_initialized_result;
/* Two explicitly supplied software function ABIs, sharing one Bus. First
 * the actual1DC84 ordered pool producer; then the declared7478 incoming CPU.
 * No target RAM snapshot, allocation result or inventory is imported between
 * phases. The consumer sees all of the producer's computed writes. */
int runtime_channel_initialized_reference(const mapper_bus *,mapper_word environment,
    mapper_word consumer_entry,const mapper_word consumer_registers[31],
    mapper_word consumer_sp,mapper_word consumer_return,mapper_word daif,
    unsigned profile,service_table_invoke_fn,void *,channel_initialized_result *);
typedef struct {
    channel_alignment_result alignment;
    channel_initialized_result initialized;
    mapper_word value,stop,missing,width,daif,reads,writes,actions;
    unsigned status,returned,alignment_completed,initialized_entered;
} channel_aligned_initialized_result;
/* Distinct derived ABI; preserves the original result layout. The initial
 * Bus supplies coldD9D7C and writable raw508710 storage. The actual writer
 * executes before both the pool-producer and host software ABI stages. */
int runtime_channel_aligned_initialized_reference(const mapper_bus *,mapper_word environment,
    mapper_word consumer_entry,const mapper_word consumer_registers[31],
    mapper_word consumer_sp,mapper_word consumer_return,mapper_word daif,
    unsigned profile,service_table_invoke_fn,void *,channel_aligned_initialized_result *);
typedef struct {
    channel_alignment_result alignment;
    channel_all_pools_bootstrap_result producer;
    channel_callbacks_result callbacks;
    channel_connected_result consumer;
    mapper_word value,stop,missing,width,daif,reads,writes,actions;
    unsigned status,returned,alignment_completed,producer_completed,callbacks_completed,consumer_entered;
} channel_published_initialized_result;
/* Actual software-stage order: alignment, CEnvironment pool producers,
 *72F4 callback publication, then the original7478 consumer incoming CPU. */
int runtime_channel_published_initialized_reference(const mapper_bus *,mapper_word environment,
    const mapper_word callback_registers[8],mapper_word consumer_entry,
    const mapper_word consumer_registers[31],mapper_word consumer_sp,
    mapper_word consumer_return,mapper_word daif,unsigned profile,
    service_table_invoke_fn,void *,channel_published_initialized_result *);
#endif
